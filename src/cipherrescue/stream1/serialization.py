"""Portable Stream 1 records, with one JSON object or SCPR block per sample.

Both forms store complete covering pairs, preserving the AND of their reasons.
The schema and the generation algorithm have independent version numbers.
Each sample has exactly one accepted encoding per form: the loaders reject any
input that the matching dump function would not write byte for byte.
See docs/stream1/DESIGN.md for the grammar and the incidence convention.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, fields
from typing import TypeVar

from ..scpr.types import CoveringPair, Reason, SCPRInstance, Signal
from .parametric import (
    GENERATOR_VERSION,
    Cell,
    Sample,
    density,
    derive_seed,
    pair_key,
)

SCHEMA_VERSION = 1
_HEADER = f"SCPR {SCHEMA_VERSION}"
_MAX_CHARS = 128 * 1024
_META_KEYS = {
    "schema_version",
    "generator_version",
    "cell",
    "index",
    "derived_seed",
    "ground_truth",
}
_Entity = TypeVar("_Entity", Signal, Reason)


def canonical_json(value: object, *, precision: int = 9) -> str:
    """Encode JSON values with sorted keys, fixed float precision and no LF."""
    if not 0 <= precision <= 9:
        raise ValueError("precision must be between 0 and 9")

    def encode(item: object) -> str:
        if isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                raise ValueError("JSON object keys must be strings")
            entries = (json.dumps(k) + ":" + encode(item[k]) for k in sorted(item))
            return "{" + ",".join(entries) + "}"
        if isinstance(item, list | tuple):
            return "[" + ",".join(map(encode, item)) + "]"
        if isinstance(item, float) and math.isfinite(item):
            return f"{item:.{precision}f}"
        return json.dumps(item, allow_nan=False)

    return encode(value)


def _metadata(sample: Sample) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "generator_version": sample.generator_version,
        "cell": asdict(sample.cell),
        "index": sample.index,
        "derived_seed": sample.derived_seed,
        "ground_truth": sorted(r.name for r in sample.ground_truth),
    }


def _cost(value: object) -> float:
    if (
        not isinstance(value, float)
        or not math.isfinite(value)
        or value <= 0
        or round(value, 6) != value
    ):
        raise ValueError("cost must be positive and finite with six-place precision")
    return value


def _tables(
    instance: SCPRInstance,
) -> tuple[
    list[tuple[str, str]],
    list[tuple[str, str, float]],
    list[tuple[list[str], list[str]]],
]:
    if any(r.evidence_weight is not None for r in instance.reasons):
        raise ValueError("the corpus archives input reasons without solver weights")
    signals = sorted((s.name, s.description) for s in instance.universe)
    reasons = sorted(
        (r.name, r.description, _cost(instance.costs[r])) for r in instance.reasons
    )
    pairs = sorted(map(pair_key, instance.covering_pairs))
    return signals, reasons, pairs


def dumps_json(sample: Sample) -> str:
    """Encode a sample as one JSON Lines record, excluding its trailing LF."""
    signals, reasons, pairs = _tables(sample.instance)
    record = dict(_metadata(sample), signals=signals, reasons=reasons, pairs=pairs)
    return canonical_json(record, precision=6)


def dumps_text(sample: Sample) -> str:
    """Encode a sample as one SCPR block, including the LF after END."""
    signals, reasons, pairs = _tables(sample.instance)
    lines = [_HEADER, "META " + canonical_json(_metadata(sample), precision=6)]
    lines.extend(f"S {name} {json.dumps(desc)}" for name, desc in signals)
    lines.extend(
        f"R {name} {cost:.6f} {json.dumps(desc)}" for name, desc, cost in reasons
    )
    lines.extend(f"P {' '.join(a)} | {' '.join(r)}" for a, r in pairs)
    return "\n".join([*lines, "END", ""])


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate JSON key")
    return result


def _parse(data: str) -> object:
    try:
        return json.loads(data, object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("excessive JSON nesting") from exc


def _rows(data: object, size: int, width: int) -> list[list[object]]:
    if (
        not isinstance(data, list)
        or len(data) != size
        or any(not isinstance(row, list) or len(row) != width for row in data)
    ):
        raise ValueError("invalid table dimensions")
    return data


def _resolve(ids: object, table: dict[str, _Entity]) -> frozenset[_Entity]:
    if (
        not isinstance(ids, list)
        or not ids
        or len(ids) > len(table)
        or any(not isinstance(name, str) or name not in table for name in ids)
        or ids != sorted(set(ids))
    ):
        raise ValueError("expected a nonempty sorted list of unique, known IDs")
    return frozenset(table[name] for name in ids)


def _restore(
    meta: object, signal_rows: object, reason_rows: object, pair_rows: object
) -> Sample:
    if not isinstance(meta, dict) or meta.keys() != _META_KEYS:
        raise ValueError("invalid sample metadata")
    for key, expected in (
        ("schema_version", SCHEMA_VERSION),
        ("generator_version", GENERATOR_VERSION),
    ):
        found = meta[key]
        if type(found) is not int or found != expected:
            shown = f" {found}" if type(found) is int and abs(found) < 10**6 else ""
            raise ValueError(
                f"unsupported {key}{shown}; this reader accepts only {key} {expected}"
            )
    coords = meta["cell"]
    if not isinstance(coords, dict) or coords.keys() != {f.name for f in fields(Cell)}:
        raise ValueError("invalid cell fields")
    cell = Cell(**coords)
    index, seed = meta["index"], meta["derived_seed"]
    if type(index) is not int or not 0 <= index < cell.instances:
        raise ValueError("index outside cell")
    if type(seed) is not int or seed != derive_seed(cell, index):
        raise ValueError("derived_seed does not match cell and index")

    signals: dict[str, Signal] = {}
    reasons: dict[str, Reason] = {}
    costs: dict[Reason, float] = {}
    for i, (name, desc) in enumerate(_rows(signal_rows, cell.signal_count, 2), 1):
        signal_id = f"S{i:02d}"
        if name != signal_id or not isinstance(desc, str):
            raise ValueError(f"invalid signal row for {signal_id}")
        signals[signal_id] = Signal(signal_id, desc)
    for i, (name, desc, cost) in enumerate(_rows(reason_rows, cell.reason_count, 3), 1):
        reason_id = f"F{i:02d}"
        if name != reason_id or not isinstance(desc, str):
            raise ValueError(f"invalid reason row for {reason_id}")
        reasons[reason_id] = Reason(reason_id, desc)
        costs[reasons[reason_id]] = _cost(cost)

    truth = _resolve(meta["ground_truth"], reasons)
    pair_limit = cell.signal_count * cell.reason_count
    if not isinstance(pair_rows, list) or not 1 <= len(pair_rows) <= pair_limit:
        raise ValueError("invalid number of covering pairs")
    pairs = [
        CoveringPair(_resolve(a, signals), _resolve(r, reasons))
        for a, r in _rows(pair_rows, len(pair_rows), 2)
    ]
    if pairs != sorted(set(pairs), key=pair_key):
        raise ValueError("pairs must be unique and sorted")
    instance = SCPRInstance(frozenset(signals.values()), frozenset(costs), pairs, costs)
    covered = {s for p in pairs if p.reason_set <= truth for s in p.covering_set}
    if len(truth) != cell.modes or covered != instance.universe:
        raise ValueError("invalid ground truth")
    tolerance = 0.5 / (instance.n * (instance.r - 1))
    if abs(density(instance) - cell.density) > tolerance + 1e-12:
        raise ValueError("density does not match cell")
    return Sample(cell, index, seed, GENERATOR_VERSION, truth, instance)


def _canonical(sample: Sample, data: str, encoded: str) -> Sample:
    if encoded != data:
        raise ValueError("record is not the canonical encoding of its sample")
    return sample


def loads_json(data: str) -> Sample:
    """Read one canonical JSON Lines record, given without its trailing LF.

    Reject malformed or inconsistent corpus data, then any other spelling of a
    valid record (whitespace, key order, number format, escapes).
    """
    if len(data) > _MAX_CHARS:
        raise ValueError("JSON record too large")
    record = _parse(data)
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    signals = record.pop("signals", None)
    reasons = record.pop("reasons", None)
    pairs = record.pop("pairs", None)
    sample = _restore(record, signals, reasons, pairs)
    return _canonical(sample, data, dumps_json(sample))


def loads_text(data: str) -> Sample:
    """Read one canonical SCPR block, including the LF after END.

    Apply the JSON reader's checks, then reject any other spelling of a valid
    block (line ends, spacing, number format, escapes).
    """
    if len(data) > _MAX_CHARS:
        raise ValueError("SCPR record too large")
    lines = data.splitlines()
    if (
        len(lines) < 3
        or lines[0] != _HEADER
        or not lines[1].startswith("META ")
        or lines[-1] != "END"
    ):
        raise ValueError("invalid SCPR header, version or terminator")
    metadata = _parse(lines[1][5:])
    signals: list[list[object]] = []
    reasons: list[list[object]] = []
    pairs: list[list[list[str]]] = []
    for line in lines[2:-1]:
        if line.startswith("S ") and not reasons and not pairs:
            _, name, desc = line.split(" ", 2)
            signals.append([name, _parse(desc)])
        elif line.startswith("R ") and not pairs:
            _, name, cost, desc = line.split(" ", 3)
            reasons.append([name, _parse(desc), _parse(cost)])
        elif line.startswith("P "):
            left, right = line[2:].split(" | ")
            pairs.append([left.split(), right.split()])
        else:
            raise ValueError("unexpected SCPR row")
    sample = _restore(metadata, signals, reasons, pairs)
    return _canonical(sample, data, dumps_text(sample))
