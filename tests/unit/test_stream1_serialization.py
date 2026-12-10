"""Versioned archive contract for the Stream 1 synthetic corpus."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from decimal import Decimal

import pytest

from cipherrescue.stream1.grid import SMOKE_GRID
from cipherrescue.stream1.parametric import Cell, Sample, generate_cell
from cipherrescue.stream1.serialization import (
    canonical_json,
    dumps_json,
    dumps_text,
    loads_json,
    loads_text,
)


@pytest.fixture
def sample() -> Sample:
    """Dense enough to force at least one genuine conjunction."""
    return next(iter(generate_cell(Cell(5, 7, 0.6, "uniform", 2, seed=2**64 - 1))))


def _archive_hashes() -> tuple[str, str]:
    json_hash, text_hash = hashlib.sha256(), hashlib.sha256()
    for cell in SMOKE_GRID:
        for sample in generate_cell(cell):
            json_hash.update((dumps_json(sample) + "\n").encode("utf-8"))
            text_hash.update(dumps_text(sample).encode("utf-8"))
    return json_hash.hexdigest(), text_hash.hexdigest()


def test_archive_bytes_are_reproducible() -> None:
    # The same UTF-8/LF fingerprints must hold on each Python in the CI matrix.
    fingerprints = _archive_hashes()
    assert fingerprints == _archive_hashes()
    assert fingerprints == (
        "b2f51b83ad4c766d6fdaf60f440cda29425a58183ac5eadaeef20fefd9e2023d",
        "50ab87f2ea100313b5135668a9ecc9542c44bd5693809e607a5797592b884025",
    )


@pytest.mark.parametrize(
    "cell",
    [*SMOKE_GRID, Cell(50, 35, 0.6, "adversarial", 3, instances=1)],
)
def test_archives_round_trip_exactly(cell: Cell) -> None:
    for original in generate_cell(cell):
        line, text = dumps_json(original), dumps_text(original)
        assert loads_json(line) == loads_text(text) == original
        assert dumps_text(loads_json(line)) == text
        assert dumps_json(loads_text(text)) == line


def test_json_schema_and_numeric_precision(sample: Sample) -> None:
    line = dumps_json(sample)
    assert "\n" not in line and "\r" not in line
    record = json.loads(line)
    assert list(record) == sorted(record)
    assert list(record["cell"]) == sorted(record["cell"])
    assert record["signals"] == sorted(
        [s.name, s.description] for s in sample.instance.universe
    )
    assert record["reasons"] == sorted(
        [r.name, r.description, cost] for r, cost in sample.instance.costs.items()
    )
    assert record["pairs"] == sorted(
        [sorted(s.name for s in p.covering_set), sorted(r.name for r in p.reason_set)]
        for p in sample.instance.covering_pairs
    )
    assert any(len(reasons) > 1 for _, reasons in record["pairs"])
    assert {
        k: v for k, v in record.items() if k not in ("signals", "reasons", "pairs")
    } == {
        "schema_version": 1,
        "generator_version": 1,
        "cell": asdict(sample.cell),
        "index": sample.index,
        "derived_seed": sample.derived_seed,
        "ground_truth": sorted(r.name for r in sample.ground_truth),
    }
    exact = json.loads(line, parse_float=Decimal)
    assert exact["cell"]["density"].as_tuple().exponent == -6
    assert all(cost.as_tuple().exponent == -6 for _, _, cost in exact["reasons"])


def test_text_is_a_portable_encoding_of_whole_pairs(sample: Sample) -> None:
    record = json.loads(dumps_json(sample))
    text = dumps_text(sample)
    assert "\r" not in text and text.endswith("END\n")
    header, meta, *rows, end = text.splitlines()
    assert (header, end) == ("SCPR 1", "END")
    expected = [f"S {s} {json.dumps(desc)}" for s, desc in record.pop("signals")]
    expected.extend(
        f"R {r} {cost:.6f} {json.dumps(desc)}"
        for r, desc, cost in record.pop("reasons")
    )
    expected.extend(
        f"P {' '.join(signals)} | {' '.join(reasons)}"
        for signals, reasons in record.pop("pairs")
    )
    assert rows == expected
    assert meta.startswith("META ") and json.loads(meta[5:]) == record


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("generator_version", 0),
        ("index", -1),
        ("derived_seed", 2**64),
        ("cell", {}),
        ("ground_truth", ["F01", "F01"]),
        ("ground_truth", ["F01", "F99"]),
        ("signals", []),
        ("reasons", ["F01"]),
        ("pairs", [[[], ["F01"]]]),
        ("pairs", [[["S01"], ["F99"]]]),
        ("pairs", [[["S01"], ["F01"]]]),
        ("extra", 1),
    ],
)
def test_invalid_json_fields_raise(sample: Sample, field: str, value: object) -> None:
    record = json.loads(dumps_json(sample))
    record[field] = value
    with pytest.raises(ValueError):
        loads_json(canonical_json(record, precision=6))


def test_loaders_validate_individual_rows_and_escaping(sample: Sample) -> None:
    record = json.loads(dumps_json(sample))
    description = 'Synthetic "header" | check\nsecond line'
    record["signals"][0][1] = description
    decoded = loads_json(canonical_json(record, precision=6))
    assert description in {s.description for s in decoded.instance.universe}
    assert loads_text(dumps_text(decoded)) == decoded
    for key in ("signals", "reasons", "pairs"):
        data = json.loads(dumps_json(sample))
        data[key][1] = data[key][0]
        with pytest.raises(ValueError):
            loads_json(canonical_json(data, precision=6))
    for cost in (0, -1, True, "1.0", float("nan")):
        record["reasons"][0][2] = cost
        with pytest.raises(ValueError):
            loads_json(json.dumps(record))


def test_invalid_text_and_incomplete_records_raise(sample: Sample) -> None:
    text = dumps_text(sample)
    for malformed in (
        text.removesuffix("END\n"),
        text + text,
        text.replace("SCPR 1", "SCPR 2"),
        text.replace("META ", "DATA "),
        text.replace("\nS ", "\nX ", 1),
        text.replace("\nR ", "\nR invalid ", 1),
        text.replace(" | ", " / ", 1),
        text.replace(" | ", " | F99 ", 1),
    ):
        with pytest.raises(ValueError):
            loads_text(malformed)


def test_ambiguous_and_excessive_records_raise(sample: Sample) -> None:
    line = dumps_json(sample)
    record = json.loads(line)
    del record["ground_truth"]
    with pytest.raises(ValueError):
        loads_json(canonical_json(record, precision=6))
    for bad in ('{"index":0,' + line[1:], "[" * 10_000, " " * 131_072 + line):
        with pytest.raises(ValueError):
            loads_json(bad)
    with pytest.raises(ValueError):
        loads_text(" " * 131_072 + dumps_text(sample))
    with pytest.raises(ValueError):
        canonical_json({"cost": float("inf")})
