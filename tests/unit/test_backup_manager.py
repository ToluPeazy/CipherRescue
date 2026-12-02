"""
Unit tests — Layer 3: BackupManager.create_backup_from_device().

Covers audit findings:
  C-04  A token is minted only when the ddrescue mapfile shows every byte
        finished; ddrescue's exit status alone is not trusted.
  C-05  The source must be a block device, the destination must not be on
        the source disk, and the destination needs room for the image.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cipherrescue.safety import backup_manager as bm
from cipherrescue.safety.backup_manager import (
    BackupError,
    BackupManager,
    IncompleteBackupError,
    parse_ddrescue_mapfile,
)
from cipherrescue.safety.write_blocker import WriteBlocker

KEY = b"k" * 32
DEVICE = "/dev/sdz"
SIZE = 4096
IMAGE = b"\xab" * SIZE

COMPLETE_MAP = """\
# Mapfile. Created by GNU ddrescue version 1.27
# current_pos  current_status  current_pass
0x00000000     +               1
#      pos        size  status
0x00000000  0x00001000  +
"""

PARTIAL_MAP = """\
# current_pos  current_status  current_pass
0x00000800     ?               1
#      pos        size  status
0x00000000  0x00000800  +
0x00000800  0x00000200  -
0x00000A00  0x00000600  +
"""

SHORT_MAP = """\
0x00000000     +
0x00000000  0x00000800  +
"""


class TestMapfileParser:
    def test_complete(self) -> None:
        st = parse_ddrescue_mapfile(COMPLETE_MAP)
        assert st.finished_bytes == SIZE
        assert st.unfinished_bytes == 0
        assert st.is_complete(SIZE)

    def test_bad_sectors_detected(self) -> None:
        st = parse_ddrescue_mapfile(PARTIAL_MAP)
        assert st.unfinished_bytes == 0x200
        assert not st.is_complete(SIZE)

    def test_short_coverage_not_complete(self) -> None:
        st = parse_ddrescue_mapfile(SHORT_MAP)
        assert st.unfinished_bytes == 0
        assert not st.is_complete(SIZE)

    def test_gap_not_complete(self) -> None:
        gap = "0x0 +\n0x0 0x800 +\n0x900 0x700 +\n"
        st = parse_ddrescue_mapfile(gap)
        assert not st.contiguous
        assert not st.is_complete(SIZE)

    @pytest.mark.parametrize("text", ["", "# only comments\n", "0x0 +\n0x0 zz +\n"])
    def test_malformed_raises(self, text: str) -> None:
        with pytest.raises(BackupError):
            parse_ddrescue_mapfile(text)


@pytest.fixture
def env(tmp_path: Path, monkeypatch):
    """Fake a block device and a ddrescue run that writes IMAGE plus a mapfile."""
    state = SimpleNamespace(mapfile=COMPLETE_MAP, returncode=0, calls=[])

    fake_st = os.stat_result(
        (stat.S_IFBLK | 0o660, 0, 0, 1, 0, 0, 0, 0, 0, 0),
        {"st_rdev": os.makedev(8, 0)},
    )
    real_stat = os.stat

    def fake_stat(path, *a, **kw):
        if path == DEVICE:
            return fake_st
        return real_stat(path, *a, **kw)

    def fake_run(argv, **kw):
        state.calls.append(argv)
        dest, mapfile = argv[-2], argv[-1]
        Path(dest).write_bytes(IMAGE)
        Path(mapfile).write_text(state.mapfile)
        return subprocess.CompletedProcess(argv, state.returncode, "", "err")

    monkeypatch.setattr(bm.os, "stat", fake_stat)
    monkeypatch.setattr(bm.os.path, "realpath", lambda p: str(p))
    monkeypatch.setattr(bm.os.path, "islink", lambda p: False)
    monkeypatch.setattr(bm, "_device_size", lambda p: SIZE)
    monkeypatch.setattr(bm, "_physical_disks", lambda maj, mnr: set())
    monkeypatch.setattr(bm.subprocess, "run", fake_run)

    blocker = WriteBlocker(session_key=KEY)
    manager = BackupManager(blocker, KEY, "sess")
    state.blocker = blocker
    state.manager = manager
    state.dest = str(tmp_path / "out.img")
    return state


# The ddrescue path runs only on the Linux live ISO and uses Unix-only device
# numbers (os.makedev, os.major), so these tests skip on Windows dev machines.
posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="block-device handling is Linux-only"
)


@posix_only
class TestCreateBackupFromDevice:
    def test_complete_backup_mints_token(self, env) -> None:
        token = env.manager.create_backup_from_device(DEVICE, env.dest)
        assert env.blocker.is_write_permitted(DEVICE)
        assert token.backup_path == env.dest

    def test_bad_sectors_block_token_even_with_exit_zero(self, env) -> None:
        env.mapfile = PARTIAL_MAP
        with pytest.raises(IncompleteBackupError) as exc:
            env.manager.create_backup_from_device(DEVICE, env.dest)
        assert exc.value.unfinished_bytes == 0x200
        assert not env.blocker.is_write_permitted(DEVICE)

    def test_short_mapfile_blocks_token(self, env) -> None:
        env.mapfile = SHORT_MAP
        with pytest.raises(IncompleteBackupError):
            env.manager.create_backup_from_device(DEVICE, env.dest)

    def test_nonzero_exit_raises(self, env) -> None:
        env.returncode = 1
        with pytest.raises(BackupError, match="exited 1"):
            env.manager.create_backup_from_device(DEVICE, env.dest)

    def test_non_block_device_rejected(self, env, monkeypatch) -> None:
        monkeypatch.setattr(
            bm.os,
            "stat",
            lambda p, *a, **k: os.stat_result((stat.S_IFREG | 0o644,) + (0,) * 9),
        )
        with pytest.raises(ValueError, match="not a block device"):
            env.manager.create_backup_from_device(DEVICE, env.dest)
        assert env.calls == []

    def test_dest_on_source_disk_rejected(self, env, monkeypatch) -> None:
        monkeypatch.setattr(bm, "_physical_disks", lambda maj, mnr: {"sdz"})
        with pytest.raises(ValueError, match="on the source disk"):
            env.manager.create_backup_from_device(DEVICE, env.dest)
        assert env.calls == []

    def test_insufficient_space_rejected(self, env, monkeypatch) -> None:
        monkeypatch.setattr(bm.shutil, "disk_usage", lambda p: SimpleNamespace(free=10))
        with pytest.raises(BackupError, match="Not enough space"):
            env.manager.create_backup_from_device(DEVICE, env.dest)
        assert env.calls == []

    def test_forbidden_dest_rejected(self, env) -> None:
        with pytest.raises(ValueError, match="forbidden"):
            env.manager.create_backup_from_device(DEVICE, "/etc/out.img")


@posix_only
class TestRegisterExistingBackup:
    """Graphify review: an existing image must be proven a full copy first."""

    def _image(self, env, data: bytes = IMAGE, mapfile: str | None = COMPLETE_MAP):
        img = Path(env.dest)
        img.write_bytes(data)
        mp = Path(env.dest + ".map")
        if mapfile is not None:
            mp.write_text(mapfile)
        return str(img), str(mp)

    def test_complete_image_with_mapfile_accepted(self, env) -> None:
        img, mp = self._image(env)
        token = env.manager.register_existing_backup(DEVICE, img, mp)
        assert env.blocker.is_write_permitted(DEVICE)
        assert token.backup_path == img

    def test_arbitrary_small_file_rejected(self, env) -> None:
        img, mp = self._image(env, data=b"")
        with pytest.raises(ValueError, match="cannot be a full copy"):
            env.manager.register_existing_backup(DEVICE, img, mp)
        assert not env.blocker.is_write_permitted(DEVICE)

    def test_missing_mapfile_rejected(self, env) -> None:
        img, mp = self._image(env, mapfile=None)
        with pytest.raises(BackupError, match="Cannot read ddrescue mapfile"):
            env.manager.register_existing_backup(DEVICE, img, mp)
        assert not env.blocker.is_write_permitted(DEVICE)

    def test_incomplete_mapfile_rejected(self, env) -> None:
        img, mp = self._image(env, mapfile=PARTIAL_MAP)
        with pytest.raises(IncompleteBackupError):
            env.manager.register_existing_backup(DEVICE, img, mp)

    def test_non_dev_path_rejected(self, env) -> None:
        img, mp = self._image(env)
        with pytest.raises(ValueError, match="Invalid device path"):
            env.manager.register_existing_backup("/etc/passwd", img, mp)

    def test_relative_path_rejected(self, env) -> None:
        img, mp = self._image(env)
        with pytest.raises(ValueError, match="Invalid device path"):
            env.manager.register_existing_backup("dev/sda", img, mp)

    def test_image_must_be_regular_file(self, env, tmp_path: Path) -> None:
        _, mp = self._image(env)
        with pytest.raises(ValueError, match="not a regular file"):
            env.manager.register_existing_backup(DEVICE, str(tmp_path), mp)


@posix_only
class TestPhysicalDisks:
    """Graphify review: stacked devices must resolve to their physical disks."""

    @staticmethod
    def _fake_sysfs(root: Path) -> None:
        """Build a minimal /sys: sda with partitions sda1 and sda2, sdb with
        sdb1, dm-0 (e.g. an LVM or LUKS mapping) on sda2, and dm-1 on dm-0."""
        dev = root / "devices"
        sda = dev / "pci0" / "block" / "sda"
        sdb = dev / "pci0" / "block" / "sdb"
        dm0 = dev / "virtual" / "block" / "dm-0"
        dm1 = dev / "virtual" / "block" / "dm-1"
        for part in (sda / "sda1", sda / "sda2", sdb / "sdb1"):
            part.mkdir(parents=True)
            (part / "partition").write_text("1\n")
        for d in (dm0 / "slaves", dm1 / "slaves"):
            d.mkdir(parents=True)
        (dm0 / "slaves" / "sda2").symlink_to(sda / "sda2")
        (dm1 / "slaves" / "dm-0").symlink_to(dm0)
        links = root / "dev" / "block"
        links.mkdir(parents=True)
        for majmin, target in {
            "8:0": sda,
            "8:1": sda / "sda1",
            "8:2": sda / "sda2",
            "8:17": sdb / "sdb1",
            "253:0": dm0,
            "253:1": dm1,
        }.items():
            (links / majmin).symlink_to(target)

    @pytest.fixture
    def sysfs(self, tmp_path: Path, monkeypatch) -> Path:
        self._fake_sysfs(tmp_path)
        monkeypatch.setattr(bm, "_SYSFS", str(tmp_path))
        return tmp_path

    def test_partition_resolves_to_disk(self, sysfs: Path) -> None:
        assert bm._physical_disks(8, 1) == {"sda"}

    def test_mapped_device_resolves_to_physical_disk(self, sysfs: Path) -> None:
        assert bm._physical_disks(253, 0) == {"sda"}

    def test_nested_mapping_resolves_to_physical_disk(self, sysfs: Path) -> None:
        assert bm._physical_disks(253, 1) == {"sda"}

    def test_unknown_device_returns_empty(self, sysfs: Path) -> None:
        assert bm._physical_disks(0, 999_999) == set()

    def _stat(self, major: int, minor: int, mode: int) -> os.stat_result:
        dev = os.makedev(major, minor)
        return os.stat_result(
            (mode | 0o660, 0, dev, 1, 0, 0, 0, 0, 0, 0), {"st_rdev": dev}
        )

    def _check(self, sysfs, monkeypatch, src, dest) -> None:
        real_stat = os.stat
        dest_dir = sysfs / "mnt"
        dest_dir.mkdir(exist_ok=True)

        def fake_stat(path, *a, **kw):
            if str(path) == str(dest_dir):
                return self._stat(*dest, stat.S_IFDIR)
            return real_stat(path, *a, **kw)

        monkeypatch.setattr(bm.os, "stat", fake_stat)
        bm._check_dest_not_on_source(
            self._stat(*src, stat.S_IFBLK), str(dest_dir / "out.img")
        )

    def test_dest_on_partition_of_mapped_source_disk_rejected(
        self, sysfs: Path, monkeypatch
    ) -> None:
        with pytest.raises(ValueError, match="on the source disk"):
            self._check(sysfs, monkeypatch, src=(253, 1), dest=(8, 1))

    def test_dest_on_other_disk_accepted(self, sysfs: Path, monkeypatch) -> None:
        self._check(sysfs, monkeypatch, src=(253, 1), dest=(8, 17))
