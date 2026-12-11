"""Review checks: known answers, fixed bytes, round trips, hostile input, resume."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import shutil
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
from cipherrescue.stream1.grid import DEFAULT_GRID, SMOKE_GRID
from cipherrescue.stream1.parametric import Cell, Sample, density, generate_cell
from cipherrescue.stream1.serialization import (
    canonical_json,
    dumps_json,
    dumps_text,
    loads_json,
    loads_text,
)

_CHEAPER = "cheaper_alternative"
_EQUAL = "equal_cost_alternative"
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
    planted_cost = sum(costs[name] for name in planted.split())
    expected = None if planted == optimum else _CHEAPER
    if expected and value == pytest.approx(planted_cost, abs=1e-9):
        expected = _EQUAL
    assert checks["c3_classification"] == expected
    shared = set(planted.split()) & set(optimum.split())
    assert checks["planted_overlap"] == len(shared)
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
def test_dense_adversarial_plant_is_certified_despite_an_lp_gap(modes: int) -> None:
    # Generator v2 has no lure. At n = 5, d = 0.6 only k = 2 has a gadget,
    # which lets the LP pay 0.9 for a block the plant covers at 1.0. Filler
    # conjunctions can open a smaller integrality gap in any cell.
    (sample,) = generate_cell(Cell(5, 7, 0.6, "adversarial", modes, instances=1))
    instance, truth = sample.instance, sample.ground_truth
    solution = SCPRSolver().solve(instance)
    assert solution.optimal_reasons == truth
    assert solution.solver_phase in ("reduction", "ilp")
    checks = benchmark.evaluate(solution, truth)
    assert checks["objective"] == pytest.approx(float(modes), abs=1e-12)
    assert checks["planted_cost"] == modes
    assert (checks["c1"], checks["c3"], checks["certified"]) == (True, True, True)
    assert checks["c3_classification"] is None
    delta = checks["delta"]
    assert isinstance(delta, float) and delta >= 0
    if modes == 2:
        assert delta > 0.05 and checks["c2_review"] is True


@pytest.mark.parametrize("modes", [1, 2, 3])
def test_sparse_adversarial_traps_never_displace_the_plant(modes: int) -> None:
    # At d = 0.1 cheap traps cover only non-witness signals.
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
        assert checks["c3_classification"] == _EQUAL

    tie = SCPRSolution(instance, alternative, 1.0, 1.0, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(tie, truth)
    assert (checks["c3"], checks["c3_classification"]) == (False, _EQUAL)
    assert checks["certified"] is True
    assert checks["delta"] == 0.0


@pytest.mark.parametrize(
    ("extra", "classification", "certified"),
    [(0.0, _EQUAL, True), (1e-6, _ERROR, False)],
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


# Planted P1 P2 at cost 1.0; each case names the answer, its cost and the result.
_C3_CASES = {
    "tie": ("Q1 Q2", {"Q1": 0.4, "Q2": 0.6}, _EQUAL, 0, True),
    "strictly cheaper": ("Q1 Q2", {"Q1": 0.3, "Q2": 0.4}, _CHEAPER, 0, True),
    "partial overlap": ("P1 Q2", {"Q1": 0.9, "Q2": 0.2}, _CHEAPER, 1, True),
    "costlier": ("Q1 Q2", {"Q1": 0.6, "Q2": 0.6}, _ERROR, 0, False),
}


@pytest.mark.parametrize("case", sorted(_C3_CASES))
def test_c3_known_answers_split_alternatives_and_count_overlap(case: str) -> None:
    answer, extra, label, overlap, certified = _C3_CASES[case]
    instance = _instance(
        [("s1", "P1"), ("s2", "P2"), ("s1", "Q1"), ("s2", "Q2")],
        {"P1": 0.5, "P2": 0.5, **extra},
    )
    chosen = _named(instance, answer)
    cost = sum(instance.costs[r] for r in chosen)
    solution = SCPRSolution(instance, chosen, cost, cost, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(solution, _named(instance, "P1 P2"))
    assert checks["c1"] is True
    assert checks["c3"] is False
    assert checks["c3_classification"] == label
    assert checks["planted_overlap"] == overlap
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
    assert checks["c3_classification"] == (None if chosen == truth else _CHEAPER)
    exact = benchmark.evaluate(replace(answer, solver_phase="ilp"), truth)
    assert exact["certified"] is True
    assert exact["c2_review"] is False


def test_misreported_objective_is_never_certified_even_for_the_plant() -> None:
    pairs, costs, planted, _, _ = _KNOWN["cheaper distractor set"]
    instance = _instance(pairs, costs)
    truth = _named(instance, planted)
    # The plant costs 2.0, but the answer claims 1.0 with a matching bound.
    answer = SCPRSolution(instance, truth, 1.0, 1.0, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(answer, truth)
    assert (checks["c1"], checks["c3"], checks["delta"]) == (True, True, 0.0)
    assert checks["certified"] is False
    assert checks["c2_review"] is True


@pytest.mark.parametrize(
    ("objective", "bound", "certified", "review"),
    [
        (2.0, 2.0 - 1e-7, True, True),
        (2.0, 2.0 + 1e-7, False, True),
        (2.0 + 1e-7, 2.0, False, True),
        (2.0, 2.0 - 5e-10, True, False),
    ],
)
def test_gap_and_cost_tolerance_is_one_billionth(
    objective: float, bound: float, certified: bool, review: bool
) -> None:
    pairs, costs, planted, _, _ = _KNOWN["cheaper distractor set"]
    instance = _instance(pairs, costs)
    truth = _named(instance, planted)
    answer = SCPRSolution(instance, truth, objective, bound, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(answer, truth)
    assert checks["c1"] is True
    assert checks["certified"] is certified
    assert checks["c2_review"] is review


# ── Determinism and fixed fingerprints ──────────────────────────────────────

# SHA-256 of each cell's JSON Lines and SCPR text archive. Computed in separate
# processes on CPython 3.11.18, 3.12.3 and 3.13.18 with PYTHONHASHSEED values
# 0, 1, 42, 87654321 and 4294967295. All fifteen runs agreed.
_PINNED = [
    (
        Cell(5, 7, 0.1, "uniform", 1, instances=2, seed=0),
        "a2d5e93cb43c14b44dcfcc6dbcd711f0096dacf909c01ba9e6eadb76b65a65be",
        "a13832cd8402405e4552ebaaa0db1aba6642915768e116cd23100a9a5acf7438",
    ),
    (
        Cell(5, 7, 0.1, "adversarial", 3, instances=2),
        "981cda6aeb7c3e4f807dc116ad90da837bccffeaaf2b3f4aeed6f5f2f3dc7c98",
        "ff13b06de994cda233c9e6929a006f6a36e290d19860ae732c4729cb94a57edc",
    ),
    (
        Cell(10, 14, 0.6, "adversarial", 2, instances=2, seed=1),
        "f2196dce6aeb9a370127e345fdb5372d11ff06e598e5ecaeb1a4b6df9492e376",
        "7dd406d328daca69d407dcea1ebf35a8133028cfdd52f914393e566747e16c4a",
    ),
    (
        Cell(20, 21, 0.35, "gaussian", 2, instances=2),
        "01e9bc11ce5b9ffca3079444487c68559f196ba8d5923e318219c34cea04cbf6",
        "f35e69a49d0f33fc6199cc76835770465133bfaf822e3b4134a024107542a5ff",
    ),
    (
        Cell(35, 28, 0.123457, "uniform", 3, instances=2, seed=7),
        "3d19dbbdd7769399a0fe25308c75cb8de924cd49b63f399629c78597c92151f8",
        "57714a538aac768c14313544b1855de0be6b2aa251b98b743d69d46dde496d49",
    ),
    (
        Cell(50, 35, 0.6, "gaussian", 3, instances=2, seed=2**64 - 1),
        "26039de96daadd3155bbf03835868870a1dc73e3e611dcf136b033d9df70e4b0",
        "5a888533671a0e58506e23dc351193a336773a83db39d9e045abffa7ab19a325",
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
    "byte order mark": lambda line: "\ufeff" + line,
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
    assert loads_json(line) == victim
    hostile = _HOSTILE_JSON[case](line)
    assert hostile != line
    with pytest.raises(ValueError) as rejected:
        loads_json(hostile)
    # A field check must fire before the final canonical-encoding check.
    assert "canonical" not in str(rejected.value)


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


def _move_all(prefix: str, after: str) -> Callable[[str], str]:
    """Move every row with the prefix, in order, after the rows with another."""

    def build(text: str) -> str:
        rows = text.split("\n")
        moved = [row for row in rows if row.startswith(prefix)]
        rows = [row for row in rows if not row.startswith(prefix)]
        last = max(i for i, other in enumerate(rows) if other.startswith(after))
        return "\n".join(rows[: last + 1] + moved + rows[last + 1 :])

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
    "signal block after reasons": _move_all("S ", "R "),
    "reason block after pairs": _move_all("R ", "P "),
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
    with pytest.raises(ValueError) as rejected:
        loads_text(hostile)
    assert "canonical" not in str(rejected.value)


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


def _covers(instance: SCPRInstance, selected: frozenset[Reason]) -> bool:
    return instance.universe == {
        signal
        for pair in instance.covering_pairs
        if pair.reason_set <= selected
        for signal in pair.covering_set
    }


@pytest.mark.parametrize("form", ["json", "text"])
def test_loaders_reject_a_plant_that_no_longer_covers_the_signals(
    victim: Sample, form: str
) -> None:
    encode = dumps_json if form == "json" else dumps_text
    load = loads_json if form == "json" else loads_text
    instance, truth = victim.instance, victim.ground_truth
    keep = min(truth, key=lambda r: r.name)
    swap = next(
        r
        for r in sorted(instance.reasons - truth, key=lambda r: r.name)
        if not _covers(instance, frozenset({keep, r}))
    )
    # Same pairs, sizes, IDs, seed and density. Only the plant is wrong.
    wrong = replace(victim, ground_truth=frozenset({keep, swap}))
    assert len(wrong.ground_truth) == victim.cell.modes
    assert load(encode(victim)) == victim
    with pytest.raises(ValueError):
        load(encode(wrong))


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
    names = ("manifest.json", ".gitignore", "corpus.jsonl", "corpus.txt", "summary.csv")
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
        # Only the manifest, its ignore rule and the journal prefix survive a crash.
        assert sorted(p.name for p in out.iterdir()) == [
            ".gitignore",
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


# ── Real smoke content, provenance and output path guards ───────────────────

# Verified on CPython 3.11.18, 3.12.3 and 3.13.18 with the locked SciPy builds.
_SMOKE_ANSWERS = {
    "C0000-0000": ("ilp", ["F02", "F03", "F04"]),
    "C0000-0001": ("ilp", ["F01", "F03", "F07"]),
    "C0001-0000": ("ilp", ["F01", "F04"]),
    "C0001-0001": ("ilp", ["F03", "F06"]),
    "C0002-0000": ("ilp", ["F07"]),
    "C0002-0001": ("ilp", ["F05"]),
}
_SMOKE_GRID_HASH = "b7adb524351cfd09910fef526b9984ba64400604cab249cd757eb14503b39b73"
_DEFAULT_GRID_HASH = "3b876b6a399628891fa1e0bb766f1e2943573e482e9f22e4c77d93598ccbbb8c"


def _number(row: dict[str, object], key: str) -> float:
    value = row[key]
    assert isinstance(value, float)
    return value


def test_real_smoke_run_certifies_every_planted_diagnosis(uninterrupted: Path) -> None:
    rows = _rows(uninterrupted)
    answers = {row["instance_id"]: (row["phase"], row["selected"]) for row in rows}
    assert answers == _SMOKE_ANSWERS
    for row, sample in zip(rows, _SMOKE, strict=True):
        assert row["selected"] == sorted(r.name for r in sample.ground_truth)
        costs = {r.name: cost for r, cost in sample.instance.costs.items()}
        selected = row["selected"]
        assert isinstance(selected, list)
        cost = math.fsum(costs[name] for name in selected)
        assert abs(_number(row, "objective") - cost) <= 1e-9
        assert abs(_number(row, "planted_cost") - cost) <= 1e-9
        assert abs(_number(row, "delta")) <= 1e-9
        assert _number(row, "lp_lower_bound") > 0
        assert row["c1"] is True
        assert row["certified"] is True
        assert row["c3"] is True
        assert row["c3_classification"] is None
        assert row["c2_review"] is False


def test_manifest_pins_both_grid_hashes_and_the_smoke_flag(uninterrupted: Path) -> None:
    manifest = json.loads((uninterrupted / "manifest.json").read_text("utf-8"))
    assert manifest["grid_hash"] == _SMOKE_GRID_HASH
    assert (manifest["smoke"], manifest["cells"], manifest["instances"]) == (True, 3, 6)
    full = benchmark._manifest(DEFAULT_GRID, False, None)
    assert full["grid_hash"] == _DEFAULT_GRID_HASH
    assert (full["smoke"], full["cells"], full["instances"]) == (False, 675, 13_500)
    cells = canonical_json([asdict(cell) for cell in DEFAULT_GRID], precision=6)
    assert hashlib.sha256(cells.encode("utf-8")).hexdigest() == _DEFAULT_GRID_HASH


def test_resume_rejects_a_row_changed_without_its_checksum(
    tmp_path: Path, uninterrupted: Path
) -> None:
    out = tmp_path / "run"
    shutil.copytree(uninterrupted, out)
    journal = out / "results.jsonl"
    lines = journal.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[0])
    # Nothing else reads wall_seconds, so only the stale row_hash can object.
    row["wall_seconds"] = _number(row, "wall_seconds") + 1.0
    lines[0] = canonical_json(row)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    before = journal.read_bytes()
    with pytest.raises(ValueError, match="checksum|damaged"):
        benchmark.run(out, smoke=True, resume=True)
    assert journal.read_bytes() == before


def test_explicit_commit_must_match_a_readable_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = "a" * 40
    monkeypatch.setattr(benchmark, "_git_commit", lambda root: head)
    out = tmp_path / "run"
    for other in ("b" * 40, "b" * 64, head.upper()):
        with pytest.raises(ValueError):
            benchmark.run(out, smoke=True, git_commit=other)
        assert not out.exists()
    benchmark.run(out, smoke=True, git_commit=head)
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert manifest["git_commit"] == head


def test_git_reference_outside_refs_is_ignored(tmp_path: Path) -> None:
    git = tmp_path / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (tmp_path / "planted").write_text("e" * 40 + "\n", encoding="ascii")
    (git / "refs" / "heads" / "a b").write_text("f" * 40 + "\n", encoding="ascii")
    for ref in ("refs/heads/../../../planted", "refs/heads/a b"):
        (git / "HEAD").write_text(f"ref: {ref}\n", encoding="ascii")
        assert benchmark._git_commit(tmp_path) is None


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symbolic links are unavailable here: {exc}")


@pytest.mark.parametrize("where", ["managed file", "output directory", "ancestor"])
def test_symbolic_links_are_refused_before_any_write(
    tmp_path: Path, where: str
) -> None:
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep")
    real = tmp_path / "real"
    real.mkdir()
    if where == "managed file":
        out = real
        _symlink(real / "results.jsonl", outside)
    elif where == "output directory":
        out = tmp_path / "link"
        _symlink(out, real)
    else:
        _symlink(tmp_path / "parent", real)
        out = tmp_path / "parent" / "run"
    with pytest.raises(ValueError):
        benchmark.run(out, smoke=True, overwrite=True)
    assert outside.read_bytes() == b"keep"
    expected = ["results.jsonl"] if where == "managed file" else []
    assert sorted(p.name for p in real.iterdir()) == expected
