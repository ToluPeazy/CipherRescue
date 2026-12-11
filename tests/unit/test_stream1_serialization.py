"""Versioned archive contract for the Stream 1 synthetic corpus."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import asdict
from decimal import Decimal

import pytest

from cipherrescue.stream1.grid import DEFAULT_GRID, SMOKE_GRID
from cipherrescue.stream1.parametric import (
    GENERATOR_VERSION,
    Cell,
    Sample,
    generate_cell,
)
from cipherrescue.stream1.serialization import (
    _MAX_CHARS,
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
        "6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da",
        "46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030",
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


def test_first_sample_of_every_grid_cell_round_trips() -> None:
    for cell in DEFAULT_GRID:
        sample = next(iter(generate_cell(cell)))
        line, text = dumps_json(sample), dumps_text(sample)
        assert max(len(line), len(text)) < _MAX_CHARS
        assert loads_json(line) == loads_text(text) == sample


def _seven_place_cost(line: str) -> str:
    token = f"{json.loads(line)['reasons'][0][2]:.6f}"
    return line.replace(f",{token}]", f",{token}0]", 1)


# Each variant decodes to the same JSON value as the canonical line.
_NON_CANONICAL_JSON: dict[str, Callable[[str], str]] = {
    "leading space": lambda line: " " + line,
    "trailing space": lambda line: line + " ",
    "trailing LF": lambda line: line + "\n",
    "trailing CRLF": lambda line: line + "\r\n",
    "space after comma": lambda line: line.replace(",", ", ", 1),
    "space after colon": lambda line: line.replace(":", ": ", 1),
    "reordered keys": lambda line: (
        '{"schema_version":1,' + line[1:].replace(',"schema_version":1', "", 1)
    ),
    "short density": lambda line: line.replace(":0.600000,", ":0.6,", 1),
    "exponent density": lambda line: line.replace(":0.600000,", ":6e-1,", 1),
    "seven-place density": lambda line: line.replace(":0.600000,", ":0.6000000,", 1),
    "seven-place cost": _seven_place_cost,
    "escaped ASCII description": lambda line: line.replace(
        '"Synthetic', '"\\u0053ynthetic', 1
    ),
    "escaped ASCII ID": lambda line: line.replace('"S01"', '"\\u005301"', 1),
    "escaped solidus": lambda line: line.replace("MBR/GPT", "MBR\\/GPT", 1),
}


@pytest.mark.parametrize("case", sorted(_NON_CANONICAL_JSON))
def test_json_loader_accepts_only_the_canonical_encoding(
    sample: Sample, case: str
) -> None:
    line = dumps_json(sample)
    variant = _NON_CANONICAL_JSON[case](line)
    assert variant != line and json.loads(variant) == json.loads(line)
    with pytest.raises(ValueError, match="canonical"):
        loads_json(variant)


def _row(pattern: str, replacement: str) -> Callable[[str], str]:
    """Rewrite the first row the pattern matches, keeping every value."""

    def build(text: str) -> str:
        rows = text.split("\n")
        index = next(i for i, row in enumerate(rows) if re.search(pattern, row))
        rows[index] = re.sub(pattern, replacement, rows[index], count=1)
        return "\n".join(rows)

    return build


_NON_CANONICAL_TEXT: dict[str, Callable[[str], str]] = {
    "CRLF line ends": lambda text: text.replace("\n", "\r\n"),
    "form feed line ends": lambda text: text.replace("\n", "\f"),
    "no LF after END": lambda text: text.removesuffix("\n"),
    "two spaces after META": _row(r"^META ", "META  "),
    "short META density": _row(r":0\.600000,", ":0.6,"),
    "trailing space on a signal row": _row(r"^(S .*)$", r"\1 "),
    "trailing space on a reason row": _row(r"^(R .*)$", r"\1 "),
    "trailing space on a pair row": _row(r"^(P .*)$", r"\1 "),
    "seven-place cost": _row(r"^(R F01 \d+\.\d{6}) ", r"\g<1>0 "),
    "escaped ASCII description": _row(r'^S S01 "Synthetic', r'S S01 "\\u0053ynthetic'),
    "tab between pair signals": _row(r"^(P S\d+) (?=S)", "\\1\t"),
    "two spaces between pair reasons": _row(r"(\| F\d+) (?=F)", r"\1  "),
}


@pytest.mark.parametrize("case", sorted(_NON_CANONICAL_TEXT))
def test_text_loader_accepts_only_the_canonical_encoding(
    sample: Sample, case: str
) -> None:
    text = dumps_text(sample)
    variant = _NON_CANONICAL_TEXT[case](text)
    assert variant != text
    with pytest.raises(ValueError, match="canonical"):
        loads_text(variant)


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
        "generator_version": GENERATOR_VERSION,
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


def test_records_of_another_generator_version_name_both_versions(
    sample: Sample,
) -> None:
    current = f'"generator_version":{GENERATOR_VERSION},'
    for version in (GENERATOR_VERSION - 1, GENERATOR_VERSION + 1):
        older = f'"generator_version":{version},'
        message = (
            f"unsupported generator_version {version}; "
            f"this reader accepts only generator_version {GENERATOR_VERSION}"
        )
        line, text = dumps_json(sample), dumps_text(sample)
        assert line.count(current) == text.count(current) == 1
        with pytest.raises(ValueError, match=f"^{message}$"):
            loads_json(line.replace(current, older))
        with pytest.raises(ValueError, match=f"^{message}$"):
            loads_text(text.replace(current, older))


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
