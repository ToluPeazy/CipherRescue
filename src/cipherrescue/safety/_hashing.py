"""Shared file-hashing helper for the safety layer."""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK = 4 * 1024 * 1024


def sha256_file(path: str) -> str:
    """Compute SHA-256 hex digest of a regular file, reading in 4 MiB chunks.

    Raises ValueError if the path is not a regular file, blocking reads from
    special files such as /dev/zero that would loop indefinitely (F-11).
    """
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"Backup image is not a regular file: {path!r}")
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()
