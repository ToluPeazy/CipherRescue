"""
Layer 3 — Safety & Audit: WriteBlocker.

The WriteBlocker enforces Theorem 3.1 (Boot Write-Isolation):

    No write operation can reach a target block device without:
        (a) a valid BackupToken τ certifying a complete backup, and
        (b) explicit operator confirmation in the TUI.

Tokens are single-use and time-bound, and the backup image is re-hashed at
the moment of the write so that a backup altered or deleted after the token
was minted cannot authorise a write (TOCTOU, audit C-03).

Implementation note: the OS-level write barrier (Alpine initramfs read-only
mount policy) and this application-level gate are independent.  Both must
be bypassed simultaneously for an unintended write to occur.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from ._hashing import sha256_file
from .credentials import KeyMaterial, SecureBuffer, as_secure_buffer

logger = logging.getLogger(__name__)

#: Default lifetime of a BackupToken, in seconds.
DEFAULT_MAX_TOKEN_AGE_S = 30 * 60
#: Tolerated clock skew for tokens stamped slightly in the future.
_FUTURE_SKEW_S = 5.0


@dataclass(frozen=True)
class BackupToken:
    """
    Cryptographic token certifying that a complete backup exists.

    Issued by BackupManager after verifying backup integrity.
    Required by write_gate() before any plugin write is permitted.

    Attributes:
        device_path:    Absolute path to the target device.
        backup_path:    Path to the backup image, re-hashed at write time.
        backup_sha256:  SHA-256 of the backup image (hex string).
        timestamp:      Unix timestamp at which the backup was verified.
        session_id:     Unique identifier for the recovery session.
        hmac:           HMAC_K(session_id ∥ device_path ∥ backup_path ∥
                        backup_sha256 ∥ timestamp) under the token subkey K.
    """

    device_path: str
    backup_path: str
    backup_sha256: str
    timestamp: float
    session_id: str
    hmac: str

    def _message(self) -> bytes:
        """Single source of truth for the HMAC message field ordering.

        Fields are length-prefixed (4-byte big-endian uint) to prevent
        separator-collision attacks (F-01). Timestamp is serialised at 6 d.p.
        for cross-platform consistency (F-05).
        """
        parts = [
            self.session_id,
            self.device_path,
            self.backup_path,
            self.backup_sha256,
            f"{self.timestamp:.6f}",
        ]
        out = b""
        for p in parts:
            enc = p.encode()
            out += len(enc).to_bytes(4, "big") + enc
        return out

    def verify(self, key: KeyMaterial) -> None:
        """Raise PermissionError if the token HMAC is invalid under ``key``."""
        buf = as_secure_buffer(key)
        expected = _hmac.new(buf.raw, self._message(), hashlib.sha256).hexdigest()
        if not _hmac.compare_digest(expected, self.hmac):
            raise PermissionError(
                f"BackupToken HMAC verification failed for {self.device_path!r}. "
                "Token may have been forged or issued under a different session key."
            )

    @classmethod
    def create_signed(
        cls,
        *,
        session_key: KeyMaterial,
        session_id: str,
        device_path: str,
        backup_path: str,
        backup_sha256: str,
        timestamp: float | None = None,
    ) -> BackupToken:
        """Construct and HMAC-sign a new BackupToken."""
        ts = timestamp if timestamp is not None else time.time()
        proto = cls(
            device_path=device_path,
            backup_path=backup_path,
            backup_sha256=backup_sha256,
            timestamp=ts,
            session_id=session_id,
            hmac="",
        )
        buf = as_secure_buffer(session_key)
        mac = _hmac.new(buf.raw, proto._message(), hashlib.sha256).hexdigest()
        return cls(
            device_path=device_path,
            backup_path=backup_path,
            backup_sha256=backup_sha256,
            timestamp=ts,
            session_id=session_id,
            hmac=mac,
        )


class WriteBlocker:
    """
    Application-level write gate (Layer 3).

    All plugin write operations must route through write_gate().
    Direct OS-level writes bypassing this class will fail at the
    initramfs level (Theorem 3.1), providing defence-in-depth.

    Usage::

        blocker = WriteBlocker(session_key=keys.token)
        token = backup_manager.create_backup_from_device(device_path, backup_path)
        blocker.write_gate(device_path, token)   # consumes the token
        plugin.execute_recovery(device_path)
    """

    def __init__(
        self,
        session_key: KeyMaterial,
        *,
        max_token_age_s: float = DEFAULT_MAX_TOKEN_AGE_S,
        clock: Callable[[], float] = time.time,
    ) -> None:
        # Holds a reference to the caller's SecureBuffer (no private copy),
        # so zeroing the session keys disables this gate too (C-01).
        self._key: SecureBuffer = as_secure_buffer(session_key)
        self._max_age = max_token_age_s
        self._clock = clock
        self._issued_tokens: dict[str, BackupToken] = {}

    def register_token(self, token: BackupToken) -> None:
        """Register a BackupToken issued by BackupManager.

        Logs a warning if a token for this device already exists, since
        silent replacement could mask a double-backup flow (F-12).
        """
        if token.device_path in self._issued_tokens:
            logger.warning(
                "WriteBlocker: replacing existing registered token for %s",
                token.device_path,
            )
        self._issued_tokens[token.device_path] = token

    def _check_device_path(self, device_path: str, token: BackupToken) -> None:
        if token.device_path != device_path:
            raise ValueError(
                f"Token device {token.device_path!r} does not match "
                f"target device {device_path!r}."
            )

    def _check_fresh(self, token: BackupToken) -> None:
        age = self._clock() - token.timestamp
        if age < -_FUTURE_SKEW_S:
            raise PermissionError(
                f"BackupToken for {token.device_path!r} is dated in the future."
            )
        if age > self._max_age:
            raise PermissionError(
                f"BackupToken for {token.device_path!r} has expired "
                f"({age:.0f}s old; limit {self._max_age:.0f}s). "
                "Re-verify the backup to mint a new token."
            )

    def write_gate(self, device_path: str, token: BackupToken) -> None:
        """
        Verify and consume ``token``, permitting one write to device_path.

        Checks performed in order:
          1. Token device path matches the requested target.
          2. Token was registered by BackupManager for this session.
          3. Presented token is identical to the registered token (F-04).
          4. HMAC recomputed under the token subkey matches.
          5. Token is within its lifetime (C-02).
          6. The backup image still exists and hashes to backup_sha256 (C-03).

        On success the token is removed, so it authorises exactly one write
        (C-02). A token that fails check 4, 5 or 6 is also removed.

        Raises:
            ValueError:      If the token device path does not match.
            PermissionError: If any other check fails.
        """
        self._check_device_path(device_path, token)
        registered = self._issued_tokens.get(device_path)
        if registered is None:
            raise PermissionError(
                f"No registered backup token for {device_path!r}. "
                "A verified backup must be made first (BackupManager)."
            )
        if not _hmac.compare_digest(registered.hmac, token.hmac):
            raise PermissionError(
                f"Presented token for {device_path!r} does not match "
                "the registered token."
            )
        try:
            token.verify(self._key)
            self._check_fresh(token)
            try:
                actual = sha256_file(token.backup_path)
            except (OSError, ValueError) as exc:
                raise PermissionError(
                    f"Backup image {token.backup_path!r} is missing or "
                    f"unreadable at write time: {exc}"
                ) from exc
            if not _hmac.compare_digest(actual, token.backup_sha256):
                raise PermissionError(
                    f"Backup image {token.backup_path!r} has changed since "
                    "the token was issued (SHA-256 mismatch)."
                )
        except PermissionError:
            self._issued_tokens.pop(device_path, None)
            raise

        del self._issued_tokens[device_path]
        logger.info(
            "WriteBlocker: write permitted to %s (backup=%s...); token consumed",
            device_path,
            token.backup_sha256[:16],
        )

    def is_write_permitted(self, device_path: str) -> bool:
        """Return True iff a registered, authentic, unexpired token exists.

        Does not re-hash the backup image; write_gate() does that.
        """
        token = self._issued_tokens.get(device_path)
        if token is None:
            return False
        try:
            token.verify(self._key)
            self._check_fresh(token)
        except PermissionError:
            return False
        return True
