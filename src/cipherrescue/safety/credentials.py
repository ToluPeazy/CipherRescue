"""
Layer 3 — Safety & Audit: SecureBuffer and session key management.

Provides mlock-backed, explicitly zeroable credential buffers per spec §7.2,
and HKDF-derived session subkeys per spec Definition 3.1.

Zeroing model
-------------
CPython cannot guarantee that every copy of a secret is wiped: ``bytes``
objects are immutable, and the ``hmac``/``hashlib`` C code keeps its own
internal key pads. What this module does guarantee is narrower and testable:

* key material is generated directly into a ``bytearray`` (never via an
  intermediate ``bytes`` object on Linux);
* every CipherRescue component holds a *reference* to the same SecureBuffer
  rather than its own copy, so one ``zero()`` call wipes the only long-lived
  copy that CipherRescue owns;
* a zeroed buffer refuses further use instead of silently yielding an empty
  key.

Residual exposure (HKDF output bytes, hmac internal state) is short-lived and
documented in the spec's threat model rather than hidden.

mlock() is attempted on Linux; where it is unavailable (Windows, macOS
without entitlement, CI without CAP_IPC_LOCK) the buffer degrades to an
in-memory bytearray with explicit zeroing only.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
from types import TracebackType

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

_MLOCK_AVAILABLE = False
_libc: ctypes.CDLL | None = None

if sys.platform.startswith("linux"):
    try:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        _MLOCK_AVAILABLE = True
    except OSError:
        pass


def _mlock(addr: int, length: int) -> bool:
    """Call mlock(2). Returns True on success."""
    if not _MLOCK_AVAILABLE or _libc is None:
        return False
    ret: int = _libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(length))
    return ret == 0


def _munlock(addr: int, length: int) -> None:
    """Call munlock(2). Silent on failure."""
    if _MLOCK_AVAILABLE and _libc is not None:
        _libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(length))


class ZeroedBufferError(RuntimeError):
    """Raised when key material is requested from a buffer already zeroed."""


class SecureBuffer:
    """
    A bytearray-backed credential buffer that:
      - Attempts mlock() to prevent the contents being swapped to disk.
      - Zeros memory explicitly via ctypes.memset on release/close.

    Usage::

        with SecureBuffer(passphrase.encode()) as buf:
            plugin.authenticate(device, buf.raw)
        # buffer is zeroed here

    Prefer ``raw`` (the internal bytearray, no copy) over ``value`` (an
    immutable bytes copy that cannot be wiped). After close() or __exit__,
    ``value`` returns b'', ``raw`` raises ZeroedBufferError, and
    ``is_zeroed`` is True.
    """

    def __init__(self, data: bytes | bytearray, *, wipe_source: bool = False) -> None:
        self._buf = bytearray(data)
        self._length = len(self._buf)
        self.is_zeroed = False
        if wipe_source and isinstance(data, bytearray):
            _memset_zero(data)
        self._lock()

    @classmethod
    def random(cls, length: int) -> SecureBuffer:
        """Return a buffer of ``length`` CSPRNG bytes, read straight into it.

        On Linux the bytes are read from /dev/urandom with ``readinto`` so no
        intermediate immutable ``bytes`` object holds the key.
        """
        if length <= 0:
            raise ValueError("length must be positive")
        buf = cls.__new__(cls)
        buf._buf = bytearray(length)
        buf._length = length
        buf.is_zeroed = False
        try:
            with open("/dev/urandom", "rb", buffering=0) as f:
                got = f.readinto(buf._buf)
            if got != length:
                raise OSError("short read from /dev/urandom")
        except OSError:
            buf._buf[:] = os.urandom(length)
        buf._lock()
        return buf

    def _lock(self) -> None:
        if self._length == 0:
            return
        addr = (ctypes.c_char * self._length).from_buffer(self._buf)
        locked = _mlock(ctypes.addressof(addr), self._length)
        if not locked and _MLOCK_AVAILABLE:
            logger.warning(
                "SecureBuffer: mlock failed for %d-byte buffer "
                "(CAP_IPC_LOCK may be required)",
                self._length,
            )

    def __len__(self) -> int:
        return 0 if self.is_zeroed else self._length

    @property
    def raw(self) -> bytearray:
        """The internal bytearray (no copy). Do not retain a reference."""
        if self.is_zeroed:
            raise ZeroedBufferError("key material has been zeroed")
        return self._buf

    @property
    def value(self) -> bytes:
        """Return an immutable copy, or b'' if zeroed. Prefer ``raw``."""
        if self.is_zeroed:
            return b""
        return bytes(self._buf)

    def zero(self) -> None:
        """Explicitly zero the buffer via ctypes.memset and munlock."""
        if self.is_zeroed:
            return
        if self._length > 0:
            addr = (ctypes.c_char * self._length).from_buffer(self._buf)
            ctypes.memset(addr, 0, self._length)
            _munlock(ctypes.addressof(addr), self._length)
        self.is_zeroed = True

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.zero()

    def __del__(self) -> None:
        if hasattr(self, "_buf"):
            self.zero()


def _memset_zero(data: bytearray) -> None:
    if data:
        addr = (ctypes.c_char * len(data)).from_buffer(data)
        ctypes.memset(addr, 0, len(data))


# Domain-separation labels for HKDF subkeys (spec Definition 3.1).
AUDIT_LOG_LABEL = b"cipherrescue/v1/audit-log-mac"
BACKUP_TOKEN_LABEL = b"cipherrescue/v1/backup-token-mac"


def derive_subkey(
    master: SecureBuffer, label: bytes, salt: bytes, length: int = 32
) -> SecureBuffer:
    """Derive an HKDF-SHA256 subkey from ``master`` into a new SecureBuffer."""
    derived = HKDF(
        algorithm=hashes.SHA256(), length=length, salt=salt, info=label
    ).derive(master.raw)
    out = SecureBuffer(derived)
    del derived  # immutable bytes: dropped promptly, cannot be wiped
    return out


class SessionKeys:
    """
    Master session key plus independent subkeys for each MAC domain.

    The audit log and the backup-token gate each get their own HKDF subkey,
    so a key recovered from one domain cannot forge objects in the other.
    """

    def __init__(self, session_id: str) -> None:
        salt = session_id.encode()
        self._master = SecureBuffer.random(32)
        self.audit = derive_subkey(self._master, AUDIT_LOG_LABEL, salt)
        self.token = derive_subkey(self._master, BACKUP_TOKEN_LABEL, salt)

    @property
    def buffers(self) -> tuple[SecureBuffer, ...]:
        return (self._master, self.audit, self.token)

    def zero_all(self) -> None:
        for buf in self.buffers:
            buf.zero()

    @property
    def is_zeroed(self) -> bool:
        return all(b.is_zeroed for b in self.buffers)


KeyMaterial = bytes | bytearray | SecureBuffer


def as_secure_buffer(key: KeyMaterial) -> SecureBuffer:
    """Return ``key`` itself if it is a SecureBuffer, else wrap a copy of it."""
    if isinstance(key, SecureBuffer):
        return key
    return SecureBuffer(key)
