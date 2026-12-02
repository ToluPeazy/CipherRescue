"""
Unit tests — Layer 6: Orchestration state machine (P0-2).

Verifies that:
  - INIT → EXECUTE directly raises InvalidTransitionError.
  - CONFIRM → EXECUTE with backup_token=None raises MissingBackupTokenError.
  - The legitimate full path (INIT → … → REPORT) traverses end-to-end.
  - Every rejected transition produces an audit log entry.
"""

from __future__ import annotations

import json

import pytest

from cipherrescue.orchestration import (
    InvalidTransitionError,
    MissingBackupTokenError,
    Orchestrator,
    SessionContext,
    SessionState,
)
from cipherrescue.safety.audit_log import Authority
from cipherrescue.safety.backup_manager import BackupManager
from cipherrescue.safety.credentials import ZeroedBufferError
from cipherrescue.safety.write_blocker import WriteBlocker


@pytest.fixture
def ctx() -> SessionContext:
    return SessionContext(Authority.DEVICE_OWNER)


class TestInvalidTransitions:
    def test_init_to_execute_raises(self, ctx: SessionContext) -> None:
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.EXECUTE)

    def test_init_to_report_raises(self, ctx: SessionContext) -> None:
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.REPORT)

    def test_aborted_is_terminal(self, ctx: SessionContext) -> None:
        ctx.transition(SessionState.ABORTED)
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.ENUMERATE)

    def test_state_unchanged_after_invalid(self, ctx: SessionContext) -> None:
        original_state = ctx.state
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.EXECUTE)
        assert ctx.state == original_state

    def test_skip_several_states_raises(self, ctx: SessionContext) -> None:
        ctx.transition(SessionState.ENUMERATE)
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.EXECUTE)


class TestMissingBackupToken:
    def test_execute_without_backup_token_raises(self, ctx: SessionContext) -> None:
        # Walk to CONFIRM
        for s in [
            SessionState.ENUMERATE,
            SessionState.DETECT,
            SessionState.DIAGNOSE,
            SessionState.AUTH,
            SessionState.SELECT,
            SessionState.CONFIRM,
        ]:
            ctx.transition(s)

        assert ctx.backup_token is None
        with pytest.raises(MissingBackupTokenError):
            ctx.transition(SessionState.EXECUTE)

    def test_missing_backup_token_is_subclass_of_invalid_transition(
        self, ctx: SessionContext
    ) -> None:
        for s in [
            SessionState.ENUMERATE,
            SessionState.DETECT,
            SessionState.DIAGNOSE,
            SessionState.AUTH,
            SessionState.SELECT,
            SessionState.CONFIRM,
        ]:
            ctx.transition(s)
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.EXECUTE)


class TestFullPath:
    def test_full_legitimate_path(self, tmp_path) -> None:
        ctx = SessionContext(Authority.DEVICE_OWNER)

        blocker = WriteBlocker(session_key=ctx.token_key)
        manager = BackupManager(blocker, ctx.token_key, ctx.session_id)
        backup = tmp_path / "sda.img"
        backup.write_bytes(b"image")

        ctx.transition(SessionState.ENUMERATE)
        ctx.transition(SessionState.DETECT)
        ctx.transition(SessionState.DIAGNOSE)
        ctx.transition(SessionState.AUTH)
        ctx.transition(SessionState.SELECT)
        ctx.transition(SessionState.CONFIRM)

        # Wire backup_token (as orchestrator would after BackupManager)
        ctx.backup_token = manager.create_backup("/dev/sda", str(backup))

        ctx.transition(SessionState.EXECUTE)
        ctx.transition(SessionState.REPORT)

        assert ctx.state == SessionState.REPORT

    def test_auth_failure_returns_to_detect(self) -> None:
        ctx = SessionContext(Authority.DEVICE_OWNER)
        for s in [
            SessionState.ENUMERATE,
            SessionState.DETECT,
            SessionState.DIAGNOSE,
            SessionState.AUTH,
        ]:
            ctx.transition(s)

        # AUTH failure → DETECT (not ENUMERATE)
        ctx.transition(SessionState.DETECT)
        assert ctx.state == SessionState.DETECT


class TestAuthRateLimit:
    """AUTH→DETECT (failure path) must be blocked after MAX_AUTH_ATTEMPTS."""

    def _walk_to_auth(self, ctx: SessionContext) -> None:
        for s in [
            SessionState.ENUMERATE,
            SessionState.DETECT,
            SessionState.DIAGNOSE,
            SessionState.AUTH,
        ]:
            ctx.transition(s)

    def _cycle_auth_failure(self, ctx: SessionContext) -> None:
        """One AUTH failure cycle: AUTH → DETECT → DIAGNOSE → AUTH."""
        ctx.transition(SessionState.DETECT)
        ctx.transition(SessionState.DIAGNOSE)
        ctx.transition(SessionState.AUTH)

    def test_first_four_failures_allowed(self) -> None:
        from cipherrescue.orchestration import MAX_AUTH_ATTEMPTS

        ctx = SessionContext(Authority.DEVICE_OWNER)
        self._walk_to_auth(ctx)

        for _ in range(MAX_AUTH_ATTEMPTS - 1):
            self._cycle_auth_failure(ctx)

        assert ctx.state == SessionState.AUTH

    def test_max_failures_locks_session(self) -> None:
        from cipherrescue.orchestration import MAX_AUTH_ATTEMPTS

        ctx = SessionContext(Authority.DEVICE_OWNER)
        self._walk_to_auth(ctx)

        for _ in range(MAX_AUTH_ATTEMPTS - 1):
            self._cycle_auth_failure(ctx)

        # The Nth failure attempt must raise.
        with pytest.raises(InvalidTransitionError, match="locked"):
            ctx.transition(SessionState.DETECT)

    def test_abort_still_allowed_after_lock(self) -> None:
        from cipherrescue.orchestration import MAX_AUTH_ATTEMPTS

        ctx = SessionContext(Authority.DEVICE_OWNER)
        self._walk_to_auth(ctx)

        for _ in range(MAX_AUTH_ATTEMPTS - 1):
            self._cycle_auth_failure(ctx)

        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.DETECT)

        # ABORTED must still be reachable even after the lock triggers.
        ctx.transition(SessionState.ABORTED)
        assert ctx.state == SessionState.ABORTED


class TestAuditLogOnRejection:
    def test_rejected_transition_logged(self, ctx: SessionContext) -> None:
        with pytest.raises(InvalidTransitionError):
            ctx.transition(SessionState.EXECUTE)

        entries = json.loads(ctx.audit_log.export_json())
        rejected = [e for e in entries if e["event_type"] == "REJECTED_TRANSITION"]
        assert len(rejected) == 1
        assert rejected[0]["payload"]["to"] == "EXECUTE"

    def test_missing_backup_token_logged(self, ctx: SessionContext) -> None:
        for s in [
            SessionState.ENUMERATE,
            SessionState.DETECT,
            SessionState.DIAGNOSE,
            SessionState.AUTH,
            SessionState.SELECT,
            SessionState.CONFIRM,
        ]:
            ctx.transition(s)

        with pytest.raises(MissingBackupTokenError):
            ctx.transition(SessionState.EXECUTE)

        entries = json.loads(ctx.audit_log.export_json())
        rejected = [e for e in entries if e["event_type"] == "REJECTED_TRANSITION"]
        assert len(rejected) >= 1


class TestKeyZeroing:
    """C-01: after zero_key() no CipherRescue component can use the keys."""

    def test_abort_zeroes_every_holder(self, tmp_path) -> None:
        orch = Orchestrator()
        ctx = orch.start_session(Authority.DEVICE_OWNER)
        blocker = WriteBlocker(session_key=ctx.token_key)
        manager = BackupManager(blocker, ctx.token_key, ctx.session_id)
        backup = tmp_path / "sda.img"
        backup.write_bytes(b"image")
        token = manager.create_backup("/dev/sda", str(backup))

        orch.abort("test")

        assert ctx.keys.is_zeroed
        assert ctx.audit_log._key.is_zeroed
        assert blocker._key.is_zeroed
        assert manager._key.is_zeroed
        # Components share buffers rather than holding copies.
        assert ctx.audit_log._key is ctx.keys.audit
        assert blocker._key is ctx.keys.token
        with pytest.raises(ZeroedBufferError):
            blocker.write_gate("/dev/sda", token)

    def test_audit_and_token_keys_differ(self) -> None:
        ctx = SessionContext(Authority.DEVICE_OWNER)
        assert ctx.keys.audit.raw != ctx.keys.token.raw
