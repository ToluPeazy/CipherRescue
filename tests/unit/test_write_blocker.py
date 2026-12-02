"""
Unit tests — Layer 3: WriteBlocker + BackupManager.

Verifies that:
  - A token constructed directly (bypassing BackupManager) is rejected.
  - A token issued for device A is rejected when presented for device B.
  - A token whose HMAC is recomputed under a different key is rejected.
  - A legitimately issued token passes write_gate() exactly once (C-02).
  - Expired and future-dated tokens are rejected (C-02).
  - A backup altered or deleted after minting blocks the write (C-03).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from cipherrescue.safety.backup_manager import BackupManager
from cipherrescue.safety.write_blocker import BackupToken, WriteBlocker

SESSION_KEY = b"test-session-key-32-bytes-padded"
SESSION_ID = "test-session-001"
DEVICE_A = "/dev/sda"
DEVICE_B = "/dev/sdb"
BACKUP_BYTES = b"backup image contents" * 100


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def backup_file(tmp_path: Path) -> Path:
    p = tmp_path / "sda.img"
    p.write_bytes(BACKUP_BYTES)
    return p


@pytest.fixture
def blocker(clock: FakeClock) -> WriteBlocker:
    return WriteBlocker(session_key=SESSION_KEY, clock=clock)


@pytest.fixture
def manager(blocker: WriteBlocker, clock: FakeClock, monkeypatch) -> BackupManager:
    # Mint tokens on the same fake clock the blocker uses.
    monkeypatch.setattr(
        "cipherrescue.safety.write_blocker.time.time", lambda: clock.now
    )
    return BackupManager(blocker, session_key=SESSION_KEY, session_id=SESSION_ID)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestWriteBlockerForgedToken:
    def test_forged_token_rejected_no_registration(
        self, blocker: WriteBlocker, backup_file: Path
    ) -> None:
        forged = BackupToken.create_signed(
            session_key=SESSION_KEY,
            session_id=SESSION_ID,
            device_path=DEVICE_A,
            backup_path=str(backup_file),
            backup_sha256=_sha(BACKUP_BYTES),
        )
        with pytest.raises(PermissionError, match="No registered backup token"):
            blocker.write_gate(DEVICE_A, forged)

    def test_forged_token_wrong_hmac_also_rejected(
        self, blocker: WriteBlocker, backup_file: Path
    ) -> None:
        forged = BackupToken(
            device_path=DEVICE_A,
            backup_path=str(backup_file),
            backup_sha256=_sha(BACKUP_BYTES),
            timestamp=0.0,
            session_id=SESSION_ID,
            hmac="0" * 64,
        )
        with pytest.raises(PermissionError):
            blocker.write_gate(DEVICE_A, forged)


class TestWriteBlockerDeviceMismatch:
    def test_token_device_a_rejected_for_device_b(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token_a = manager.create_backup(DEVICE_A, str(backup_file))
        with pytest.raises(ValueError, match="does not match"):
            blocker.write_gate(DEVICE_B, token_a)

    def test_token_device_a_accepted_for_device_a(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token_a = manager.create_backup(DEVICE_A, str(backup_file))
        blocker.write_gate(DEVICE_A, token_a)


class TestWriteBlockerWrongSessionKey:
    def test_wrong_session_key_rejected(
        self, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        other_blocker = WriteBlocker(session_key=b"different-key-32-bytes-paddingg!")
        other_blocker.register_token(token)
        with pytest.raises(PermissionError, match="HMAC verification failed"):
            other_blocker.write_gate(DEVICE_A, token)


class TestWriteBlockerLegitimateFlow:
    def test_legitimate_token_accepted(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        blocker.write_gate(DEVICE_A, token)

    def test_is_write_permitted_false_before_backup(
        self, blocker: WriteBlocker
    ) -> None:
        assert blocker.is_write_permitted(DEVICE_A) is False

    def test_is_write_permitted_true_after_backup(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        manager.create_backup(DEVICE_A, str(backup_file))
        assert blocker.is_write_permitted(DEVICE_A) is True

    def test_is_write_permitted_per_device(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        manager.create_backup(DEVICE_A, str(backup_file))
        assert blocker.is_write_permitted(DEVICE_A) is True
        assert blocker.is_write_permitted(DEVICE_B) is False

    def test_digest_computed_from_file_not_caller(
        self, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        assert token.backup_sha256 == _sha(BACKUP_BYTES)


class TestSingleUseAndLifetime:
    """C-02: tokens authorise one write and expire."""

    def test_token_cannot_be_replayed(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        blocker.write_gate(DEVICE_A, token)
        with pytest.raises(PermissionError, match="No registered backup token"):
            blocker.write_gate(DEVICE_A, token)
        assert blocker.is_write_permitted(DEVICE_A) is False

    def test_expired_token_rejected_and_dropped(
        self,
        blocker: WriteBlocker,
        manager: BackupManager,
        backup_file: Path,
        clock: FakeClock,
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        clock.now += 31 * 60
        assert blocker.is_write_permitted(DEVICE_A) is False
        with pytest.raises(PermissionError, match="expired"):
            blocker.write_gate(DEVICE_A, token)
        with pytest.raises(PermissionError, match="No registered"):
            blocker.write_gate(DEVICE_A, token)

    def test_token_within_lifetime_accepted(
        self,
        blocker: WriteBlocker,
        manager: BackupManager,
        backup_file: Path,
        clock: FakeClock,
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        clock.now += 29 * 60
        blocker.write_gate(DEVICE_A, token)

    def test_future_dated_token_rejected(
        self, blocker: WriteBlocker, backup_file: Path, clock: FakeClock
    ) -> None:
        token = BackupToken.create_signed(
            session_key=SESSION_KEY,
            session_id=SESSION_ID,
            device_path=DEVICE_A,
            backup_path=str(backup_file),
            backup_sha256=_sha(BACKUP_BYTES),
            timestamp=clock.now + 3600,
        )
        blocker.register_token(token)
        with pytest.raises(PermissionError, match="future"):
            blocker.write_gate(DEVICE_A, token)


class TestBackupReverifiedAtWrite:
    """C-03: the backup image is re-hashed when the write happens."""

    def test_modified_backup_blocks_write(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        backup_file.write_bytes(BACKUP_BYTES + b"tampered")
        with pytest.raises(PermissionError, match="has changed"):
            blocker.write_gate(DEVICE_A, token)
        assert blocker.is_write_permitted(DEVICE_A) is False

    def test_deleted_backup_blocks_write(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        backup_file.unlink()
        with pytest.raises(PermissionError, match="missing or unreadable"):
            blocker.write_gate(DEVICE_A, token)

    def test_backup_path_bound_into_hmac(
        self,
        blocker: WriteBlocker,
        manager: BackupManager,
        backup_file: Path,
        tmp_path: Path,
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        decoy = tmp_path / "decoy.img"
        decoy.write_bytes(BACKUP_BYTES)
        swapped = BackupToken(
            device_path=token.device_path,
            backup_path=str(decoy),
            backup_sha256=token.backup_sha256,
            timestamp=token.timestamp,
            session_id=token.session_id,
            hmac=token.hmac,
        )
        blocker.register_token(swapped)
        with pytest.raises(PermissionError, match="HMAC verification failed"):
            blocker.write_gate(DEVICE_A, swapped)


class TestTokenIdentityCheck:
    def test_different_valid_token_rejected(
        self, blocker: WriteBlocker, manager: BackupManager, backup_file: Path
    ) -> None:
        manager.create_backup(DEVICE_A, str(backup_file))
        t2 = BackupToken.create_signed(
            session_key=SESSION_KEY,
            session_id=SESSION_ID,
            device_path=DEVICE_A,
            backup_path=str(backup_file),
            backup_sha256=_sha(BACKUP_BYTES),
            timestamp=0.0,
        )
        with pytest.raises(PermissionError, match="does not match the registered"):
            blocker.write_gate(DEVICE_A, t2)


class TestDevicePathValidation:
    def test_non_dev_path_rejected(
        self, manager: BackupManager, backup_file: Path
    ) -> None:
        with pytest.raises(ValueError, match="Invalid device path"):
            manager.create_backup("/etc/passwd", str(backup_file))

    def test_relative_path_rejected(
        self, manager: BackupManager, backup_file: Path
    ) -> None:
        with pytest.raises(ValueError, match="Invalid device path"):
            manager.create_backup("dev/sda", str(backup_file))

    def test_valid_dev_path_accepted(
        self, manager: BackupManager, backup_file: Path
    ) -> None:
        token = manager.create_backup(DEVICE_A, str(backup_file))
        assert token.device_path == DEVICE_A

    def test_backup_must_be_regular_file(
        self, manager: BackupManager, tmp_path: Path
    ) -> None:
        with pytest.raises(ValueError, match="not a regular file"):
            manager.create_backup(DEVICE_A, str(tmp_path))
