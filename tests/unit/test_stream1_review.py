"""Review checks: known answers, fixed bytes, round trips, hostile input, resume."""

from __future__ import annotations

import csv
import hashlib
import json
import random
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, BinaryIO

import pytest

from cipherrescue.scpr.engine import SCPRSolver
from cipherrescue.scpr.types import (
    CoveringPair,
    Reason,
    SCPRInstance,
    SCPRSolution,
    Signal,
)
from cipherrescue.stream1 import _run_files, benchmark
from cipherrescue.stream1.grid import SMOKE_GRID
from cipherrescue.stream1.parametric import Cell, Sample, density, generate_cell
from cipherrescue.stream1.serialization import (
    canonical_json,
    dumps_json,
    dumps_text,
    loads_json,
    loads_text,
)

_ALTERNATIVE = "equal or cheaper alternative explanation"
_ERROR = "solver or engine error"
_LIMIT = 131_072


# ── Known answers ───────────────────────────────────────────────────────────


def _instance(pairs: list[tuple[str, str]], costs: dict[str, float]) -> SCPRInstance:
    """Build an instance from space-separated signal and reason names."""
    reasons = {name: Reason(name) for name in costs}
    covering = [
        CoveringPair(
            frozenset(Signal(name) for name in signals.split()),
            frozenset(reasons[name] for name in required.split()),
        )
        for signals, required in pairs
    ]
    return SCPRInstance(
        frozenset(s for pair in covering for s in pair.covering_set),
        frozenset(reasons.values()),
        covering,
        {reasons[name]: cost for name, cost in costs.items()},
    )


def _named(instance: SCPRInstance, names: str) -> frozenset[Reason]:
    wanted = set(names.split())
    found = frozenset(r for r in instance.reasons if r.name in wanted)
    assert len(found) == len(wanted)
    return found


_KNOWN = {
    # P1 + P2 cost 2. D1 + D2 cover the same signals for 1.2, and D3 for 1.5.
    "cheaper distractor set": (
        [
            ("s1 s2", "P1"),
            ("s3 s4", "P2"),
            ("s1 s2 s3", "D1"),
            ("s4", "D2"),
            ("s1 s2 s3 s4", "D3"),
        ],
        {"P1": 1.0, "P2": 1.0, "D1": 0.6, "D2": 0.6, "D3": 1.5},
        "P1 P2",
        "D1 D2",
        1.2,
    ),
    # Only the conjunction A AND B explains all signals for 2. C + D cost 2.5.
    "conjunction is the optimum": (
        [("s1 s2 s3", "A B"), ("s1 s2", "C"), ("s3", "D")],
        {"A": 1.0, "B": 1.0, "C": 1.5, "D": 1.0},
        "A B",
        "A B",
        2.0,
    ),
    # A is cheap but useless without B. C alone is the optimum.
    "cheap conjunct is useless alone": (
        [("s1 s2 s3", "A B"), ("s1 s2 s3", "C")],
        {"A": 0.1, "B": 3.0, "C": 1.0},
        "C",
        "C",
        1.0,
    ),
    # Every signal has one pair, so structural reduction settles the plant.
    "plant forced by reduction": (
        [("s1 s2", "P1"), ("s3 s4", "P2")],
        {"P1": 0.7, "P2": 1.3},
        "P1 P2",
        "P1 P2",
        2.0,
    ),
}


@pytest.mark.parametrize("case", sorted(_KNOWN))
def test_real_solver_and_evaluate_match_hand_computed_optima(case: str) -> None:
    pairs, costs, planted, optimum, value = _KNOWN[case]
    instance = _instance(pairs, costs)
    truth = _named(instance, planted)
    solution = SCPRSolver().solve(instance)
    assert solution.optimal_reasons == _named(instance, optimum)
    checks = benchmark.evaluate(solution, truth)
    assert checks["phase"] in {"reduction", "ilp"}
    if case == "plant forced by reduction":
        assert checks["phase"] == "reduction"
    assert checks["objective"] == pytest.approx(value, abs=1e-12)
    assert checks["planted_cost"] == pytest.approx(sum(costs[r.name] for r in truth))
    # Each relaxation above is tight, so the LP bound equals the optimum.
    assert checks["lp_lower_bound"] == pytest.approx(value, abs=1e-9)
    assert checks["delta"] == pytest.approx(0.0, abs=1e-9)
    assert checks["c1"] is True
    assert checks["certified"] is True
    assert checks["c2_review"] is False
    assert checks["c3"] is (planted == optimum)
    assert checks["c3_classification"] == (None if planted == optimum else _ALTERNATIVE)
    assert checks["selected"] == sorted(optimum.split())


def test_and_pair_needs_every_member_in_evaluate() -> None:
    pairs, costs, planted, _, _ = _KNOWN["conjunction is the optimum"]
    instance = _instance(pairs, costs)
    truth = _named(instance, planted)
    half = _named(instance, "A")
    partial = SCPRSolution(instance, half, 1.0, 1.0, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(partial, truth)
    assert checks["c1"] is False
    assert checks["certified"] is False
    assert checks["c3_classification"] == _ERROR
    padded = _named(instance, "A B D")
    costlier = SCPRSolution(instance, padded, 3.0, 2.0, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(costlier, truth)
    assert checks["c1"] is True
    assert checks["certified"] is False
    assert checks["c3_classification"] == _ERROR


@pytest.mark.parametrize("modes", [1, 2, 3])
def test_full_cover_lure_legitimately_beats_the_adversarial_plant(modes: int) -> None:
    # At d = 0.6 the budget covers every signal, so the lure costs k - 0.01.
    (sample,) = generate_cell(Cell(5, 7, 0.6, "adversarial", modes, instances=1))
    instance, truth = sample.instance, sample.ground_truth
    (lure,) = (r for r in instance.reasons - truth if instance.costs[r] < modes)
    solution = SCPRSolver().solve(instance)
    assert solution.optimal_reasons == {lure}
    checks = benchmark.evaluate(solution, truth)
    assert checks["objective"] == pytest.approx(modes - 0.01, abs=1e-12)
    assert checks["planted_cost"] == modes
    assert checks["c1"] is True
    assert checks["c3"] is False
    assert checks["c3_classification"] == _ALTERNATIVE
    assert checks["certified"] is True


@pytest.mark.parametrize("modes", [1, 2, 3])
def test_partial_lure_never_displaces_the_adversarial_plant(modes: int) -> None:
    # At d = 0.1 the 0.01 lure leaves a planted witness uncovered.
    (sample,) = generate_cell(Cell(5, 7, 0.1, "adversarial", modes, instances=1))
    solution = SCPRSolver().solve(sample.instance)
    assert solution.optimal_reasons == sample.ground_truth
    checks = benchmark.evaluate(solution, sample.ground_truth)
    assert checks["objective"] == pytest.approx(float(modes), abs=1e-12)
    assert checks["c3"] is True
    assert checks["c3_classification"] is None
    assert checks["certified"] is True


def test_equal_cost_alternative_is_classified_not_rejected() -> None:
    instance = _instance(
        [("s1 s2", "P"), ("s1", "Q1"), ("s2", "Q2")],
        {"P": 1.0, "Q1": 0.5, "Q2": 0.5},
    )
    truth = _named(instance, "P")
    alternative = _named(instance, "Q1 Q2")
    solution = SCPRSolver().solve(instance)
    assert solution.optimal_reasons in (truth, alternative)
    checks = benchmark.evaluate(solution, truth)
    assert checks["objective"] == pytest.approx(1.0, abs=1e-12)
    assert checks["certified"] is True
    assert checks["c3"] is (solution.optimal_reasons == truth)
    if checks["c3"] is False:
        assert checks["c3_classification"] == _ALTERNATIVE

    tie = SCPRSolution(instance, alternative, 1.0, 1.0, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(tie, truth)
    assert (checks["c3"], checks["c3_classification"]) == (False, _ALTERNATIVE)
    assert checks["certified"] is True
    assert checks["delta"] == 0.0


@pytest.mark.parametrize(
    ("extra", "classification", "certified"),
    [(0.0, _ALTERNATIVE, True), (1e-6, _ERROR, False)],
)
def test_alternative_cost_tolerance_absorbs_only_rounding(
    extra: float, classification: str, certified: bool
) -> None:
    # 0.1 + 0.2 differs from 0.3 in binary64 but is the same planted cost.
    instance = _instance(
        [("s1 s2", "P"), ("s1", "Q1"), ("s2", "Q2")],
        {"P": 0.3, "Q1": 0.1, "Q2": 0.2 + extra},
    )
    objective = 0.1 + 0.2 + extra
    alternative = _named(instance, "Q1 Q2")
    answer = SCPRSolution(
        instance, alternative, objective, objective, {}, frozenset(), "ilp"
    )
    checks = benchmark.evaluate(answer, _named(instance, "P"))
    assert checks["c1"] is True
    assert checks["c3_classification"] == classification
    assert checks["certified"] is certified


@pytest.mark.parametrize("phase", ["ilp_approx", "greedy"])
@pytest.mark.parametrize("selected", ["P1 P2", "D1 D2"])
def test_fallback_phase_with_zero_gap_is_never_certified(
    phase: str, selected: str
) -> None:
    pairs, costs, planted, _, _ = _KNOWN["cheaper distractor set"]
    instance = _instance(pairs, costs)
    truth, chosen = _named(instance, planted), _named(instance, selected)
    cost = sum(instance.costs[r] for r in chosen)
    answer = SCPRSolution(instance, chosen, cost, cost, {}, frozenset(), phase)
    checks = benchmark.evaluate(answer, truth)
    assert checks["phase"] == phase
    assert checks["delta"] == 0.0
    assert checks["c1"] is True
    assert checks["certified"] is False
    assert checks["c2_review"] is True
    assert checks["c3"] is (chosen == truth)
    assert checks["c3_classification"] == (None if chosen == truth else _ALTERNATIVE)
    exact = benchmark.evaluate(replace(answer, solver_phase="ilp"), truth)
    assert exact["certified"] is True
    assert exact["c2_review"] is False


# ── Determinism and fixed fingerprints ──────────────────────────────────────

# SHA-256 of each cell's JSON Lines and SCPR text archive. Computed in separate
# processes on CPython 3.11.18, 3.12.3 and 3.13.18 with PYTHONHASHSEED values
# 0, 1, 42, 87654321 and 4294967295. All fifteen runs agreed.
_PINNED = [
    (
        Cell(5, 7, 0.1, "uniform", 1, instances=2, seed=0),
        "622dac5b710b128993fda8478a6b1ca749ca4f2fe560ef09333552a674fc8f9d",
        "755aac88512f8988434e4d37b0633b3054dc16b2a405ef744dbf4b59610d535f",
    ),
    (
        Cell(5, 7, 0.1, "adversarial", 3, instances=2),
        "8641b9dacddac1ba25aa552feea6654a83ea9854f9a464922e08e382ff32113f",
        "6ee055a432e5fd9864b6fd86ad9aef39add15f6e50fd4f979a29708d05f09337",
    ),
    (
        Cell(10, 14, 0.6, "adversarial", 2, instances=2, seed=1),
        "12ce8649188382dad815e8607c85da7ce6639ed3e2ef78020fa805da936726d3",
        "c0454471435d4dcfaa946ad7b6879c2b98babad7f4c2cb28f01e1435c2d7cae6",
    ),
    (
        Cell(20, 21, 0.35, "gaussian", 2, instances=2),
        "ade6cf23b0e60f747b5bfa58ba2bf68dcf7dab40b0941f3150760a25b5424d8d",
        "5cf5c9ac1379368026892da9c5442c6e083eca3c13c42faa45e5ebb2d5c62739",
    ),
    (
        Cell(35, 28, 0.123457, "uniform", 3, instances=2, seed=7),
        "114635066dabb19d2a1b74b8d58691fbfd82ab4f0fcc05ce98bea85f6be97f7c",
        "1b685885a12eb3d03e35adb832a979b4fe6cbf03efb3cc3b91d0bffe45293c05",
    ),
    (
        Cell(50, 35, 0.6, "gaussian", 3, instances=2, seed=2**64 - 1),
        "18a755776f389f828f4932c7fa9b561e10d634b436de6f2b6c9f790cbee0d479",
        "6e55dcfb631aa113f5b60439ff8a57de4245d63e1e4e3bbf546ec4967fd7c425",
    ),
]


def _encode(cell: Cell) -> tuple[str, str]:
    samples = list(generate_cell(cell))
    return (
        "".join(dumps_json(s) + "\n" for s in samples),
        "".join(dumps_text(s) for s in samples),
    )


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize(("cell", "json_sha", "text_sha"), _PINNED)
def test_pinned_cell_fingerprints(cell: Cell, json_sha: str, text_sha: str) -> None:
    lines, blocks = _encode(cell)
    assert (_digest(lines), _digest(blocks)) == (json_sha, text_sha)


def test_same_seed_in_a_fresh_object_graph_gives_identical_bytes() -> None:
    reference = [_encode(cell) for cell, _, _ in _PINNED]
    state = random.getstate()
    try:
        random.seed(20261211)
        random.random()
        # Rebuild every cell from plain values, visit them in reverse order and
        # interleave unrelated generation so no hidden state can leak.
        rebuilt = []
        for cell, _, _ in reversed(_PINNED):
            fresh = Cell(**json.loads(json.dumps(asdict(cell))))
            assert fresh == cell and fresh is not cell
            list(generate_cell(replace(cell, seed=cell.seed ^ 1)))
            rebuilt.append(_encode(fresh))
        assert list(reversed(rebuilt)) == reference
    finally:
        random.setstate(state)
    for (cell, _, _), (lines, blocks) in zip(_PINNED, reference, strict=True):
        decoded = [loads_json(line) for line in lines.splitlines()]
        assert "".join(dumps_json(s) + "\n" for s in decoded) == lines
        assert "".join(dumps_text(s) for s in decoded) == blocks
        assert all(s.cell == cell for s in decoded)


# ── Round trips over every distribution, mode count and density extreme ────

_SIZES = {1: (5, 7), 2: (50, 35), 3: (20, 21)}
_ROUND_TRIP = [
    Cell(*_SIZES[modes], level, distribution, modes, instances=2, seed=11)
    for distribution in ("uniform", "gaussian", "adversarial")
    for modes in (1, 2, 3)
    for level in (0.1, 0.6)
]


@pytest.mark.parametrize(
    "cell",
    _ROUND_TRIP,
    ids=[f"{c.distribution}-k{c.modes}-d{c.density}" for c in _ROUND_TRIP],
)
def test_round_trip_every_distribution_mode_and_density_extreme(cell: Cell) -> None:
    samples = list(generate_cell(cell))
    lines = [dumps_json(s) for s in samples]
    blocks = [dumps_text(s) for s in samples]
    for sample, line, block in zip(samples, lines, blocks, strict=True):
        assert "\n" not in line and "\r" not in line + block
        assert block.startswith("SCPR 1\nMETA ") and block.endswith("\nEND\n")
        from_json, from_text = loads_json(line), loads_text(block)
        assert from_json == from_text == sample
        assert from_json.instance.covering_pairs == sample.instance.covering_pairs
        assert from_text.instance.costs == sample.instance.costs
        assert dumps_json(from_text) == line
        assert dumps_text(from_json) == block
        n, r = cell.signal_count, cell.reason_count
        assert abs(density(from_text.instance) - cell.density) <= (
            0.5 / (n * (r - 1)) + 1e-12
        )
        if cell.density == 0.6:
            assert any(len(p.reason_set) > 1 for p in from_json.instance.covering_pairs)
    stream = "".join(blocks)
    records = stream.split("END\n")
    assert records[-1] == ""
    assert [loads_text(record + "END\n") for record in records[:-1]] == samples
    assert [loads_json(line) for line in "\n".join(lines).splitlines()] == samples


# ── Hostile and malformed records ───────────────────────────────────────────


@pytest.fixture(scope="module")
def victim() -> Sample:
    """A dense two-mode sample with at least one conjunction."""
    (sample,) = generate_cell(Cell(5, 7, 0.6, "uniform", 2, instances=1, seed=3))
    assert any(len(p.reason_set) > 1 for p in sample.instance.covering_pairs)
    return sample


def _edit(change: Callable[[Any], object]) -> Callable[[str], str]:
    """Apply a change to the decoded record and encode it again."""

    def build(line: str) -> str:
        record = json.loads(line)
        change(record)
        return json.dumps(record)

    return build


def _literal(change: Callable[[Any], object], text: str) -> Callable[[str], str]:
    """Place a raw JSON token where the change stored the marker string."""

    def build(line: str) -> str:
        edited = _edit(change)(line)
        assert edited.count('"@"') == 1
        return edited.replace('"@"', text)

    return build


def _first_multi(rows: list[list[Any]]) -> list[Any]:
    return next(row for row in rows if len(row[0]) > 1)


def _set(path: tuple[object, ...], value: object) -> Callable[[Any], object]:
    def change(record: Any) -> None:
        target = record
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return change


_HOSTILE_JSON: dict[str, Callable[[str], str]] = {
    "huge seed integer": _edit(_set(("derived_seed",), 10**400)),
    "integer beyond digit limit": _literal(_set(("index",), "@"), "9" * 5000),
    "huge signal count": _edit(_set(("cell", "signal_count"), 10**30)),
    "overflowing cost": _literal(_set(("reasons", 0, 2), "@"), "1e999"),
    "overflowing density": _literal(_set(("cell", "density"), "@"), "1e999"),
    "NaN cost": _literal(_set(("reasons", 0, 2), "@"), "NaN"),
    "negative infinity cost": _literal(_set(("reasons", 0, 2), "@"), "-Infinity"),
    "negative zero cost": _literal(_set(("reasons", 0, 2), "@"), "-0.0"),
    "seven-place cost": _edit(_set(("reasons", 0, 2), 1.2345678)),
    "cost below the floor": _edit(_set(("reasons", 0, 2), 1e-7)),
    "deep list nesting": _literal(_set(("cell",), "@"), "[" * 50_000 + "]" * 50_000),
    "deep object nesting": _literal(
        _set(("ground_truth",), "@"), '{"a":' * 20_000 + "0" + "}" * 20_000
    ),
    "signals as object": _edit(_set(("signals",), {})),
    "cost as string": _edit(_set(("reasons", 0, 2), "1.000000")),
    "cost as integer": _edit(_set(("reasons", 0, 2), 1)),
    "index as float": _edit(_set(("index",), 0.0)),
    "index as boolean": _edit(_set(("index",), False)),
    "schema version as string": _edit(_set(("schema_version",), "1")),
    "ground truth as string": _edit(_set(("ground_truth",), "F01")),
    "ground truth as integers": _edit(_set(("ground_truth",), [1, 2])),
    "cell as list": _edit(lambda r: r.update(cell=list(r["cell"].values()))),
    "signal count as float": _edit(_set(("cell", "signal_count"), 5.0)),
    "density as string": _edit(_set(("cell", "density"), "0.600000")),
    "extra cell field": _edit(_set(("cell", "extra"), 1)),
    "description as number": _edit(_set(("signals", 0, 1), 7)),
    "pair row as object": _edit(_set(("pairs", 0), {"a": 1})),
    "pair signals as string": _edit(_set(("pairs", 0, 0), "S01")),
    "signal id without padding": _edit(_set(("signals", 0, 0), "S1")),
    "lower-case signal id": _edit(_set(("signals", 0, 0), "s01")),
    "reason id zero": _edit(_set(("reasons", 0, 0), "F00")),
    "unknown signal in pair": _edit(_set(("pairs", 0, 0), ["S99"])),
    "repeated signal in pair": _edit(_set(("pairs", 0, 0), ["S01", "S01"])),
    "unsorted signals in pair": _edit(lambda r: _first_multi(r["pairs"])[0].reverse()),
    "unsorted ground truth": _edit(lambda r: r["ground_truth"].reverse()),
    "ground truth too small": _edit(lambda r: r["ground_truth"].pop()),
    "missing pairs": _edit(lambda r: r.pop("pairs")),
    "empty pairs": _edit(_set(("pairs",), [])),
    "dropped pair": _edit(lambda r: r["pairs"].pop()),
    "seed for another index": _edit(
        lambda r: (r["cell"].update(instances=2), r.update(index=1))
    ),
    "duplicate top-level key": lambda line: line.replace(
        '"schema_version":1', '"schema_version":1,"schema_version":1'
    ),
    "duplicate cell key": lambda line: line.replace('"seed":3', '"seed":3,"seed":3'),
    "byte order mark": lambda line: "﻿" + line,
    "second record": lambda line: line + "\n" + line,
    "trailing garbage": lambda line: line + "x",
    "top-level array": lambda line: "[" + line + "]",
    "top-level null": lambda line: "null",
    "empty input": lambda line: "",
    "oversize description": _edit(_set(("signals", 0, 1), "x" * _LIMIT)),
}


@pytest.mark.parametrize("case", sorted(_HOSTILE_JSON))
def test_json_loader_rejects_hostile_records(victim: Sample, case: str) -> None:
    line = dumps_json(victim)
    assert loads_json(json.dumps(json.loads(line))) == victim
    hostile = _HOSTILE_JSON[case](line)
    assert hostile != line
    with pytest.raises(ValueError):
        loads_json(hostile)


def _swap_first(prefix: str, replacement: str) -> Callable[[str], str]:
    """Replace the first row that starts with the prefix."""

    def build(text: str) -> str:
        rows = text.split("\n")
        index = next(i for i, row in enumerate(rows) if row.startswith(prefix))
        rows[index] = replacement
        return "\n".join(rows)

    return build


def _move_first(prefix: str, after: str) -> Callable[[str], str]:
    """Move the first row with the prefix after the last row with another."""

    def build(text: str) -> str:
        rows = text.split("\n")
        index = next(i for i, row in enumerate(rows) if row.startswith(prefix))
        row = rows.pop(index)
        last = max(i for i, other in enumerate(rows) if other.startswith(after))
        rows.insert(last + 1, row)
        return "\n".join(rows)

    return build


_HOSTILE_TEXT: dict[str, Callable[[str], str]] = {
    "missing END": lambda text: text.removesuffix("END\n"),
    "blank line after END": lambda text: text + "\n",
    "two END rows": lambda text: text + "END\n",
    "header version 2": lambda text: text.replace("SCPR 1\n", "SCPR 2\n", 1),
    "lower-case header": lambda text: text.replace("SCPR 1\n", "scpr 1\n", 1),
    "header trailing space": lambda text: text.replace("SCPR 1\n", "SCPR 1 \n", 1),
    "header only": lambda text: "SCPR 1\nEND\n",
    "empty input": lambda text: "",
    "META not JSON": lambda text: text.replace("META {", "META {{", 1),
    "META array": _swap_first("META ", "META []"),
    "META deep nesting": _swap_first("META ", "META " + "[" * 60_000),
    "META duplicate key": lambda text: text.replace(
        '"index":0', '"index":0,"index":0', 1
    ),
    "META huge seed": lambda text: text.replace(
        '"derived_seed":', '"derived_seed":' + "1" * 400 + "0", 1
    ),
    "META integer beyond digit limit": lambda text: text.replace(
        '"index":0', '"index":' + "9" * 5000, 1
    ),
    "signal without description": _swap_first("S S01 ", "S S01"),
    "signal description bare word": _swap_first("S S01 ", "S S01 Synthetic"),
    "signal description number": _swap_first("S S01 ", "S S01 7"),
    "signal description control byte": _swap_first("S S01 ", 'S S01 "a\x01b"'),
    "signal id without padding": _swap_first("S S01 ", 'S S1 "x"'),
    "overflowing cost": _swap_first("R F01 ", 'R F01 1e999 "x"'),
    "NaN cost": _swap_first("R F01 ", 'R F01 NaN "x"'),
    "integer cost": _swap_first("R F01 ", 'R F01 1 "x"'),
    "quoted cost": _swap_first("R F01 ", 'R F01 "1.000000" "x"'),
    "negative cost": _swap_first("R F01 ", 'R F01 -1.000000 "x"'),
    "hexadecimal cost": _swap_first("R F01 ", 'R F01 0x1 "x"'),
    "deeply nested cost": _swap_first("R F01 ", "R F01 " + "[" * 60_000 + ' "x"'),
    "reason id zero": _swap_first("R F01 ", 'R F00 1.000000 "x"'),
    "pair without separator": _swap_first("P ", "P S01 F01"),
    "pair with two separators": _swap_first("P ", "P S01 | F01 | F02"),
    "pair with empty signals": _swap_first("P ", "P  | F01"),
    "pair with unknown signal": _swap_first("P ", "P S99 | F01"),
    "signal after reasons": _move_first("S ", "R "),
    "reason after pairs": _move_first("R ", "P "),
    "unknown row tag": _swap_first("P ", "Q S01 | F01"),
    "blank inner row": lambda text: text.replace("\nS ", "\n\nS ", 1),
    "oversize description": _swap_first("S S01 ", 'S S01 "' + "x" * _LIMIT + '"'),
}


@pytest.mark.parametrize("case", sorted(_HOSTILE_TEXT))
def test_text_loader_rejects_hostile_records(victim: Sample, case: str) -> None:
    text = dumps_text(victim)
    hostile = _HOSTILE_TEXT[case](text)
    assert hostile != text
    with pytest.raises(ValueError):
        loads_text(hostile)


def _describe(sample: Sample, description: str) -> Sample:
    """Return the sample with a new description for signal S01."""
    instance = sample.instance
    old = next(s for s in instance.universe if s.name == "S01")
    new = Signal("S01", description)

    def swap(signals: frozenset[Signal]) -> frozenset[Signal]:
        return frozenset(new if s == old else s for s in signals)

    pairs = [
        CoveringPair(swap(p.covering_set), p.reason_set)
        for p in instance.covering_pairs
    ]
    rebuilt = SCPRInstance(
        swap(instance.universe), instance.reasons, pairs, dict(instance.costs)
    )
    return replace(sample, instance=rebuilt)


@pytest.mark.parametrize("form", ["json", "text"])
def test_loaders_accept_exactly_the_documented_record_limit(
    victim: Sample, form: str
) -> None:
    encode = dumps_json if form == "json" else dumps_text
    load = loads_json if form == "json" else loads_text
    base = len("Synthetic FDE observation 1")
    size = base + _LIMIT - len(encode(victim))
    widest = _describe(victim, "y" * size)
    assert len(encode(widest)) == _LIMIT
    assert load(encode(widest)) == widest
    with pytest.raises(ValueError, match="too large"):
        load(encode(_describe(victim, "y" * (size + 1))))


# ── Interrupted and resumed smoke runs ──────────────────────────────────────


class _Interrupted(Exception):
    """Stands in for a crash between two solver calls."""


_SMOKE = [sample for cell in SMOKE_GRID for sample in generate_cell(cell)]


def _rows(out: Path) -> list[dict[str, object]]:
    text = (out / "results.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def _stable(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    return [
        {k: v for k, v in row.items() if k not in ("wall_seconds", "row_hash")}
        for row in rows
    ]


@pytest.fixture(scope="module")
def uninterrupted(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("uninterrupted") / "run"
    benchmark.run(out, smoke=True)
    return out


def _check_resumed(out: Path, reference: Path) -> None:
    names = ("manifest.json", "corpus.jsonl", "corpus.txt", "summary.csv")
    for name in names:
        assert (out / name).read_bytes() == (reference / name).read_bytes(), name
    assert sorted(p.name for p in out.iterdir()) == sorted([*names, "results.jsonl"])
    rows = _rows(out)
    expected_ids = [
        f"C{i:04d}-{j:04d}" for i, cell in enumerate(SMOKE_GRID) for j in range(2)
    ]
    assert [row["instance_id"] for row in rows] == expected_ids
    assert [row["derived_seed"] for row in rows] == [s.derived_seed for s in _SMOKE]
    assert _stable(rows) == _stable(_rows(reference))
    with (out / "summary.csv").open(encoding="utf-8", newline="") as stream:
        summary = list(csv.DictReader(stream))
    assert [group["cell_id"] for group in summary] == ["C0000", "C0001", "C0002"]
    for group in summary:
        members = [row for row in rows if row["cell_id"] == group["cell_id"]]
        assert int(group["count"]) == len(members) == 2
        for key in ("c1", "c2_review", "c3", "certified"):
            assert int(group[f"{key}_count"]) == sum(r[key] is True for r in members)
        certified = sum(r["certified"] is True for r in members)
        assert group["certified_rate"] == f"{certified / len(members):.9f}"
        for row in members:
            assert row["certified"] is False or row["phase"] in {"reduction", "ilp"}


@pytest.mark.parametrize("stops", [(0,), (1,), (3,), (5,), (2, 2), (1, 4)])
def test_interrupted_smoke_run_resumes_to_the_uninterrupted_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    uninterrupted: Path,
    stops: tuple[int, ...],
) -> None:
    real_solve = SCPRSolver.solve
    solved: list[int] = []
    limit: list[int | None] = [None]

    def solve(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        if limit[0] is not None and len(solved) >= limit[0]:
            raise _Interrupted
        solved.append(next(i for i, s in enumerate(_SMOKE) if s.instance == instance))
        return real_solve(self, instance)

    monkeypatch.setattr(SCPRSolver, "solve", solve)
    out = tmp_path / "run"
    for attempt, stop in enumerate(stops):
        limit[0] = stop
        with pytest.raises(_Interrupted):
            benchmark.run(out, smoke=True, resume=attempt > 0)
        # Only the manifest and the committed journal prefix survive a crash.
        assert sorted(p.name for p in out.iterdir()) == [
            "manifest.json",
            "results.jsonl",
        ]
        assert len(_rows(out)) == stop
    limit[0] = None
    benchmark.run(out, smoke=True, resume=True)
    assert solved == list(range(len(_SMOKE)))
    _check_resumed(out, uninterrupted)
    finished = {p.name: p.read_bytes() for p in out.iterdir()}
    benchmark.run(out, smoke=True, resume=True)
    assert solved == list(range(len(_SMOKE)))
    assert {p.name: p.read_bytes() for p in out.iterdir()} == finished


def test_crash_inside_a_journal_write_discards_only_the_torn_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uninterrupted: Path
) -> None:
    commit = _run_files.append_result

    def torn(journal: BinaryIO, row: dict[str, object]) -> None:
        if row["instance_id"] == "C0001-0001":
            encoded = (canonical_json(row) + "\n").encode()
            journal.write(encoded[: len(encoded) // 2])
            journal.flush()
            raise _Interrupted
        commit(journal, row)

    out = tmp_path / "run"
    with monkeypatch.context() as patch:
        patch.setattr(benchmark, "append_result", torn)
        with pytest.raises(_Interrupted):
            benchmark.run(out, smoke=True)
    journal = (out / "results.jsonl").read_bytes()
    assert journal.count(b"\n") == 3 and not journal.endswith(b"\n")
    benchmark.run(out, smoke=True, resume=True)
    _check_resumed(out, uninterrupted)
