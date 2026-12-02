"""
Layer 3 — Safety & Audit: BackupManager.

Manages backup creation and HMAC-signed token issuance for WriteBlocker.

A token is only ever minted for an image proven to be a complete copy of the
device: either made here with ddrescue (create_backup_from_device) or made
earlier with ddrescue and checked against its mapfile and the device size
(register_existing_backup). The image is hashed here, never supplied by the
caller, and its path is bound into the token so WriteBlocker can re-hash it
at write time.

create_backup_from_device() performs a real ddrescue-backed backup. A token
is minted only when the ddrescue mapfile shows every byte of the source as
finished (audit C-04): ddrescue's exit status alone is not treated as proof
of a complete copy. Before ddrescue runs, the source must be a block device,
the destination must not sit on the source disk, and the destination
filesystem must have room for the whole image (audit C-05).
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass

from ._hashing import sha256_file
from .credentials import KeyMaterial, SecureBuffer, as_secure_buffer
from .write_blocker import BackupToken, WriteBlocker

logger = logging.getLogger(__name__)

# Only /dev/<alphanumeric-or-slash-or-dash> paths are valid block devices (F-03).
_DEVICE_RE = re.compile(r"^/dev/[a-zA-Z0-9][a-zA-Z0-9/_-]*$")

# Backup images must not target sensitive virtual or system filesystems (F-07).
_FORBIDDEN_DEST_PREFIXES = ("/proc", "/sys", "/dev", "/etc", "/boot")

# Room for the ddrescue mapfile and filesystem overhead beyond the image size.
_FREE_SPACE_MARGIN = 64 * 1024 * 1024


class BackupError(Exception):
    """Raised when backup creation or verification fails."""


class IncompleteBackupError(BackupError):
    """Raised when ddrescue finished but left unrecovered areas."""

    def __init__(self, message: str, unfinished_bytes: int) -> None:
        super().__init__(message)
        self.unfinished_bytes = unfinished_bytes


def _validate_device_path(device_path: str) -> None:
    """Raise ValueError if device_path is not a safe block-device path."""
    if not _DEVICE_RE.match(device_path):
        raise ValueError(f"Invalid device path {device_path!r}: must be /dev/<name>.")
    if os.path.islink(device_path):
        raise ValueError(f"Device path must not be a symlink: {device_path!r}")


def _validate_block_device(device_path: str) -> os.stat_result:
    """Raise ValueError unless device_path resolves to a real block device."""
    _validate_device_path(device_path)
    resolved = os.path.realpath(device_path)
    if resolved != device_path:
        raise ValueError(
            f"Device path {device_path!r} resolves elsewhere ({resolved!r}); "
            "pass the canonical /dev path."
        )
    st = os.stat(device_path)
    if not stat.S_ISBLK(st.st_mode):
        raise ValueError(f"{device_path!r} is not a block device.")
    return st


def _validate_backup_dest(backup_dest: str) -> None:
    """Raise ValueError if backup_dest resolves to a forbidden system path."""
    resolved = os.path.realpath(backup_dest)
    for prefix in _FORBIDDEN_DEST_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + os.sep):
            raise ValueError(
                f"Backup destination {backup_dest!r} resolves to a forbidden "
                f"path: {resolved!r}"
            )


# Root of sysfs; a module constant so tests can point it at a fake tree.
_SYSFS = "/sys"
_MAX_STACK_DEPTH = 16


def _disks_under(dev_dir: str, depth: int = 0) -> set[str]:
    """Return the physical disks beneath a /sys block-device directory.

    Strips a partition to its parent disk, then follows ``slaves`` links
    through stacked devices (device-mapper, LVM, LUKS mappings, md RAID) down
    to the disks that hold no further slaves.
    """
    if os.path.exists(os.path.join(dev_dir, "partition")):
        dev_dir = os.path.dirname(dev_dir)
    slaves_dir = os.path.join(dev_dir, "slaves")
    slaves = sorted(os.listdir(slaves_dir)) if os.path.isdir(slaves_dir) else []
    if not slaves or depth >= _MAX_STACK_DEPTH:
        return {os.path.basename(dev_dir)}
    disks: set[str] = set()
    for name in slaves:
        disks |= _disks_under(
            os.path.realpath(os.path.join(slaves_dir, name)), depth + 1
        )
    return disks


def _physical_disks(major: int, minor: int) -> set[str]:
    """Return the kernel names of the physical disks holding device major:minor.

    Uses /sys/dev/block. Returns an empty set when the device has no
    block-device entry (e.g. tmpfs, overlay).
    """
    sys_path = os.path.join(_SYSFS, "dev", "block", f"{major}:{minor}")
    if not os.path.exists(sys_path):
        return set()
    return _disks_under(os.path.realpath(sys_path))


def _device_size(device_path: str) -> int:
    """Return the size of a block device in bytes."""
    fd = os.open(device_path, os.O_RDONLY)
    try:
        return os.lseek(fd, 0, os.SEEK_END)
    finally:
        os.close(fd)


def _check_dest_not_on_source(source_st: os.stat_result, backup_dest: str) -> None:
    dest_dir = os.path.dirname(os.path.realpath(backup_dest)) or "."
    dest_dev = os.stat(dest_dir).st_dev
    src_disks = _physical_disks(
        os.major(source_st.st_rdev), os.minor(source_st.st_rdev)
    )
    dest_disks = _physical_disks(os.major(dest_dev), os.minor(dest_dev))
    shared = src_disks & dest_disks
    if shared:
        raise ValueError(
            f"Backup destination {backup_dest!r} is on the source disk "
            f"({', '.join(sorted(shared))}); write the backup to separate media."
        )


def _check_free_space(backup_dest: str, needed: int) -> None:
    dest_dir = os.path.dirname(os.path.realpath(backup_dest)) or "."
    free = shutil.disk_usage(dest_dir).free
    if free < needed + _FREE_SPACE_MARGIN:
        raise BackupError(
            f"Not enough space at {dest_dir!r}: need {needed + _FREE_SPACE_MARGIN} "
            f"bytes, have {free}."
        )


@dataclass(frozen=True)
class MapfileStatus:
    """Summary of a GNU ddrescue mapfile."""

    total_bytes: int
    finished_bytes: int
    unfinished_bytes: int
    contiguous: bool

    def is_complete(self, expected_size: int) -> bool:
        return (
            self.contiguous
            and self.unfinished_bytes == 0
            and self.total_bytes == expected_size
        )


def parse_ddrescue_mapfile(text: str) -> MapfileStatus:
    """Parse a GNU ddrescue mapfile.

    Format: '#' comment lines, then one status line
    ``current_pos current_status [current_pass]``, then data lines
    ``pos size status`` where status '+' means finished and '?', '*', '/',
    '-' mean not yet tried, non-trimmed, non-scraped and bad-sector.
    """
    lines = [ln.strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    if not lines:
        raise BackupError("ddrescue mapfile is empty")
    total = finished = unfinished = 0
    expected_pos = 0
    contiguous = True
    for ln in lines[1:]:  # lines[0] is the current-status line
        fields = ln.split()
        if len(fields) < 3:
            raise BackupError(f"Malformed mapfile line: {ln!r}")
        try:
            pos, size = int(fields[0], 0), int(fields[1], 0)
        except ValueError as exc:
            raise BackupError(f"Malformed mapfile line: {ln!r}") from exc
        status = fields[2]
        if pos != expected_pos:
            contiguous = False
        expected_pos = pos + size
        total += size
        if status == "+":
            finished += size
        else:
            unfinished += size
    return MapfileStatus(total, finished, unfinished, contiguous)


class BackupManager:
    """
    Issues HMAC-signed BackupTokens after verifying backup integrity.

    The token subkey K signs each token per Definition 3.2. Issued tokens are
    registered with the WriteBlocker so that structurally valid but
    never-issued tokens are rejected by write_gate().
    """

    DDRESCUE_TIMEOUT: int = 3600  # seconds; override in tests

    def __init__(
        self,
        write_blocker: WriteBlocker,
        session_key: KeyMaterial,
        session_id: str,
    ) -> None:
        self._wb = write_blocker
        self._key: SecureBuffer = as_secure_buffer(session_key)
        self._session_id = session_id

    def _mint_token(self, device_path: str, backup_path: str) -> BackupToken:
        """
        Hash a backup image already proven complete, then mint and register a token.

        Private: callers must reach it through create_backup_from_device() or
        register_existing_backup(), which first prove the image is a complete
        copy of device_path. A public route that accepted any file would let
        an arbitrary file authorise a destructive write.
        """
        backup_sha256 = sha256_file(backup_path)
        token = BackupToken.create_signed(
            session_key=self._key,
            session_id=self._session_id,
            device_path=device_path,
            backup_path=os.path.realpath(backup_path),
            backup_sha256=backup_sha256,
        )
        self._wb.register_token(token)
        logger.info(
            "BackupManager: token issued for %s (sha256=%s...)",
            device_path,
            backup_sha256[:16],
        )
        return token

    def register_existing_backup(
        self, device_path: str, backup_path: str, mapfile: str
    ) -> BackupToken:
        """
        Mint a token for a backup image made earlier with ddrescue.

        Accepted only when device_path is a real block device, the image is a
        regular file exactly the size of the device, and the image's ddrescue
        mapfile shows every byte of the device finished.

        Raises:
            ValueError:            If the source, image or mapfile is unsuitable.
            IncompleteBackupError: If the mapfile shows unrecovered areas.
        """
        source_st = _validate_block_device(device_path)
        _validate_backup_dest(backup_path)
        _check_dest_not_on_source(source_st, backup_path)
        size = _device_size(device_path)
        if not os.path.isfile(backup_path):
            raise ValueError(f"Backup image is not a regular file: {backup_path!r}")
        image_size = os.path.getsize(backup_path)
        if image_size != size:
            raise ValueError(
                f"Backup image is {image_size} bytes but {device_path} is "
                f"{size} bytes; it cannot be a full copy."
            )
        self._require_complete_mapfile(device_path, mapfile, size)
        return self._mint_token(device_path, backup_path)

    @staticmethod
    def _require_complete_mapfile(device_path: str, mapfile: str, size: int) -> None:
        try:
            with open(mapfile, encoding="ascii") as f:
                status = parse_ddrescue_mapfile(f.read())
        except OSError as exc:
            raise BackupError(f"Cannot read ddrescue mapfile {mapfile!r}") from exc
        logger.info(
            "BackupManager: mapfile finished=%d unfinished=%d total=%d device=%d",
            status.finished_bytes,
            status.unfinished_bytes,
            status.total_bytes,
            size,
        )
        if not status.is_complete(size):
            raise IncompleteBackupError(
                f"Backup of {device_path} is partial: {status.unfinished_bytes} "
                f"bytes unrecovered (mapfile covers {status.total_bytes} of "
                f"{size} bytes). No write token issued; destructive actions "
                "stay blocked.",
                unfinished_bytes=max(
                    status.unfinished_bytes, size - status.finished_bytes
                ),
            )

    def create_backup_from_device(
        self, device_path: str, backup_dest: str
    ) -> BackupToken:
        """
        Copy device_path to backup_dest with ddrescue and mint a token.

        Raises:
            ValueError:            If the source or destination is unsafe.
            BackupError:           If ddrescue fails or space is short.
            IncompleteBackupError: If any area of the source was not copied.
        """
        source_st = _validate_block_device(device_path)
        _validate_backup_dest(backup_dest)
        _check_dest_not_on_source(source_st, backup_dest)
        size = _device_size(device_path)
        _check_free_space(backup_dest, size)

        mapfile = backup_dest + ".map"
        logger.info(
            "BackupManager: starting ddrescue %s → %s", device_path, backup_dest
        )
        try:
            # Fixed argv, no shell; device_path and backup_dest validated above.
            result = subprocess.run(  # noqa: S603
                [  # noqa: S607 — ddrescue resolved from the ISO's fixed PATH
                    "ddrescue",
                    "--force",
                    "--no-split",
                    device_path,
                    backup_dest,
                    mapfile,
                ],
                capture_output=True,
                text=True,
                timeout=self.DDRESCUE_TIMEOUT,
            )
        except FileNotFoundError as exc:
            raise BackupError("ddrescue not found — ensure it is installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackupError(
                f"ddrescue timed out after {self.DDRESCUE_TIMEOUT}s"
            ) from exc

        if result.returncode != 0:
            raise BackupError(
                f"ddrescue exited {result.returncode}: {result.stderr.strip()}"
            )

        self._require_complete_mapfile(device_path, mapfile, size)

        logger.info("BackupManager: backup complete, hashing image")
        return self._mint_token(device_path, backup_dest)
