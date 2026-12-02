"""
Unit tests — Layer 3: SecureBuffer credential zeroing (Phase 1 P0-5).
"""

from __future__ import annotations

import pytest

from cipherrescue.safety.credentials import (
    AUDIT_LOG_LABEL,
    BACKUP_TOKEN_LABEL,
    SecureBuffer,
    SessionKeys,
    ZeroedBufferError,
    derive_subkey,
)


class TestSecureBuffer:
    def test_value_accessible_before_zero(self) -> None:
        with SecureBuffer(b"secret") as buf:
            assert buf.value == b"secret"

    def test_zeroed_after_context_exit(self) -> None:
        buf = SecureBuffer(b"s3cr3t")
        buf.__enter__()
        buf.__exit__(None, None, None)
        assert buf.is_zeroed is True

    def test_zero_returns_empty_after_zeroed(self) -> None:
        buf = SecureBuffer(b"password123")
        buf.zero()
        assert buf.value == b""  # is_zeroed=True → value returns b''

    def test_double_zero_safe(self) -> None:
        buf = SecureBuffer(b"data")
        buf.zero()
        buf.zero()  # must not raise
        assert buf.is_zeroed is True

    def test_empty_buffer_safe(self) -> None:
        buf = SecureBuffer(b"")
        buf.zero()
        assert buf.is_zeroed is True

    def test_context_manager_zeros_on_exception(self) -> None:
        buf_ref: SecureBuffer | None = None
        try:
            with SecureBuffer(b"creds") as buf:
                buf_ref = buf
                raise RuntimeError("simulated error")
        except RuntimeError:
            pass
        assert buf_ref is not None
        assert buf_ref.is_zeroed is True

    def test_raw_returns_internal_buffer_without_copy(self) -> None:
        buf = SecureBuffer(b"abc")
        assert buf.raw is buf.raw

    def test_raw_raises_after_zero(self) -> None:
        buf = SecureBuffer(b"abc")
        buf.zero()
        with pytest.raises(ZeroedBufferError):
            _ = buf.raw

    def test_zero_wipes_internal_bytes(self) -> None:
        buf = SecureBuffer(b"secret!")
        internal = buf._buf
        buf.zero()
        assert bytes(internal) == b"\x00" * 7

    def test_wipe_source_zeroes_caller_bytearray(self) -> None:
        src = bytearray(b"secret")
        buf = SecureBuffer(src, wipe_source=True)
        assert bytes(src) == b"\x00" * 6
        assert buf.value == b"secret"

    def test_random_buffer(self) -> None:
        a, b = SecureBuffer.random(32), SecureBuffer.random(32)
        assert len(a) == 32
        assert a.raw != b.raw


class TestSessionKeys:
    def test_subkeys_are_distinct(self) -> None:
        keys = SessionKeys("sess-1")
        assert len(keys.audit) == 32
        assert keys.audit.raw != keys.token.raw

    def test_derivation_is_deterministic_per_master(self) -> None:
        master = SecureBuffer(b"m" * 32)
        a = derive_subkey(master, AUDIT_LOG_LABEL, b"s")
        b = derive_subkey(master, AUDIT_LOG_LABEL, b"s")
        c = derive_subkey(master, BACKUP_TOKEN_LABEL, b"s")
        assert a.raw == b.raw
        assert a.raw != c.raw

    def test_zero_all(self) -> None:
        keys = SessionKeys("sess-1")
        keys.zero_all()
        assert keys.is_zeroed
        assert all(b.is_zeroed for b in keys.buffers)
