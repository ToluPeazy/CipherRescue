"""Local, single-writer output and recovery for the Stream 1 runner."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import IO, BinaryIO

from .serialization import canonical_json

_FILES = (
    "results.jsonl",
    "manifest.json",
    "corpus.jsonl",
    "corpus.txt",
    "summary.csv",
    ".gitignore",
)
_MAX_ROW = 16_384
_DEVICE = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]", re.I)
# NamedTemporaryFile inserts eight characters from [a-z0-9_] on CPython 3.11-3.13.
_STAGED = re.compile(
    r"\.stream1-(?:" + "|".join(map(re.escape, _FILES)) + r")-[a-z0-9_]{8}\.partial",
    re.ASCII,
)


def _check_path(path: Path, *, directory: bool) -> None:
    """Reject links (including Windows junctions) and non-regular files."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if reparse or not (stat.S_ISDIR(info.st_mode) if directory else regular):
        raise ValueError("Unsafe output path, link or non-regular file")


def _stale(out: Path) -> list[Path]:
    """Find staged files that a hard kill left behind, refusing any link."""
    paths = [path for path in out.iterdir() if _STAGED.fullmatch(path.name)]
    for path in paths:
        _check_path(path, directory=False)
    return paths


def _load(path: Path) -> object:
    """Parse a small JSON manifest, or return None if it cannot be read."""
    try:
        with path.open("rb") as stream:
            data = stream.read(_MAX_ROW + 1)
        if len(data) > _MAX_ROW:
            return None
        return json.loads(data)
    except (OSError, ValueError, RecursionError):
        return None


def _is_run(path: Path, manifest: dict[str, object]) -> bool:
    """Recognise a manifest with exactly the keys and schema this code writes."""
    found = _load(path)
    schema = manifest["schema_version"]
    return (
        isinstance(found, dict)
        and found.keys() == manifest.keys()
        and type(found["schema_version"]) is type(schema)
        and found["schema_version"] == schema
    )


def prepare(
    out: Path, manifest: dict[str, object], *, resume: bool, overwrite: bool
) -> None:
    """Check paths before any modification and bind a journal to one manifest."""
    if resume and overwrite:
        raise ValueError("Choose either resume or overwrite")
    windows = PureWindowsPath(out)
    if (
        ".." in windows.parts
        or windows.drive.startswith("\\")
        or (windows.drive and not windows.is_absolute())
        or any(
            ":" in part
            or part.endswith((" ", "."))
            or _DEVICE.fullmatch(part.partition(".")[0].rstrip())
            for part in windows.parts
            if part != windows.anchor
        )
    ):
        raise ValueError("Use a local output directory without traversal")
    absolute = out.absolute()
    for path in (*reversed(absolute.parents), absolute):
        _check_path(path, directory=True)
    for name in _FILES:
        _check_path(out / name, directory=False)

    path = out / "manifest.json"
    expected = canonical_json(manifest) + "\n"
    if resume:
        found = _load(path)
        old = found.get("schema_version") if isinstance(found, dict) else None
        if type(old) is int and old != manifest["schema_version"]:
            raise ValueError(
                f"The run folder has manifest schema {old}, but this release "
                f"writes {manifest['schema_version']}. Start a fresh run folder; "
                "resume does not migrate older runs"
            )
        if not path.exists() or path.stat().st_size != len(expected):
            raise ValueError("Missing or incompatible run manifest")
        if path.read_bytes() != expected.encode():
            raise ValueError("Resume requires an identical run manifest")
        for leftover in _stale(out):
            leftover.unlink(missing_ok=True)
        _ignore_all(out)
        return
    out.mkdir(parents=True, exist_ok=True)
    if overwrite:
        if any(out.iterdir()) and not _is_run(path, manifest):
            raise ValueError(
                "Overwrite refused: the folder is neither empty nor a Stream 1 run"
            )
        leftovers = _stale(out)
        # Remove the old journal first, so no new manifest can inherit old rows.
        for name in _FILES:
            (out / name).unlink(missing_ok=True)
        for leftover in leftovers:
            leftover.unlink(missing_ok=True)
    elif any(out.iterdir()):
        raise ValueError("Output directory is not empty. Use --resume or --overwrite")
    with staged(path) as stream:
        stream.write(expected)
    _ignore_all(out)


def _ignore_all(out: Path) -> None:
    """Keep Git away from the run. Like the archives, every start rewrites it."""
    with staged(out / ".gitignore") as stream:
        stream.write("*\n")


@contextmanager
def staged(path: Path) -> Iterator[IO[str]]:
    """Publish a derived archive or summary only once its stream is complete."""
    stream = NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        dir=path.parent,
        prefix=f".stream1-{path.name}-",
        suffix=".partial",
        delete=False,
    )
    temporary = Path(stream.name)
    try:
        with stream:
            yield stream
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _digest(row: dict[str, object]) -> str:
    return hashlib.sha256(canonical_json(row).encode()).hexdigest()


def append_result(journal: BinaryIO, row: dict[str, object]) -> None:
    """Commit one record. Only an LF-terminated row counts on restart."""
    record = canonical_json({**row, "row_hash": _digest(row)})
    journal.write((record + "\n").encode())
    journal.flush()
    os.fsync(journal.fileno())


def read_result(journal: BinaryIO) -> dict[str, object] | None:
    """Read one bounded record, removing a torn final write at EOF only."""
    position = journal.tell()
    line = journal.readline(_MAX_ROW + 1)
    if len(line) > _MAX_ROW:
        raise ValueError("Oversized result row")
    if not line:
        return None
    if not line.endswith(b"\n"):
        journal.seek(position)
        journal.truncate()
        return None
    try:
        row = json.loads(line)
        if not isinstance(row, dict) or row.pop("row_hash", None) != _digest(row):
            raise ValueError("Result checksum mismatch")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Invalid or damaged result row") from exc
    return row
