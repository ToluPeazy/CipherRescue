"""Independent checks of the Stream 1 grid and planted SCPR construction."""

from __future__ import annotations

import hashlib
import itertools
import random
import statistics
from dataclasses import asdict, replace
from decimal import ROUND_FLOOR, ROUND_HALF_UP, Decimal, DefaultContext, Inexact

import pytest

from cipherrescue.scpr.types import CoveringPair, Reason, SCPRInstance, Signal
from cipherrescue.stream1.grid import DEFAULT_GRID, SMOKE_GRID
from cipherrescue.stream1.parametric import (
    GENERATOR_VERSION,
    Cell,
    density,
    derive_seed,
    generate_cell,
)
from cipherrescue.stream1.serialization import dumps_json


def _cover(instance: SCPRInstance, selected: frozenset[Reason]) -> set[Signal]:
    return {
        signal
        for pair in instance.covering_pairs
        if pair.reason_set <= selected
        for signal in pair.covering_set
    }


def test_grid_is_the_full_cartesian_product() -> None:
    expected = {
        Cell(n, r, d, family, k, instances=20, seed=42)
        for n, r, d, family, k in itertools.product(
            (5, 10, 20, 35, 50),
            (7, 14, 21, 28, 35),
            (0.1, 0.35, 0.6),
            ("uniform", "gaussian", "adversarial"),
            (1, 2, 3),
        )
    }
    assert len(DEFAULT_GRID) == len(expected) == 675
    assert set(DEFAULT_GRID) == expected
    assert sum(cell.instances for cell in DEFAULT_GRID) == 13_500
    assert SMOKE_GRID == (
        Cell(5, 7, 0.1, "adversarial", 3, 2),
        Cell(10, 14, 0.35, "uniform", 2, 2),
        Cell(20, 21, 0.6, "gaussian", 1, 2),
    )


def test_one_sample_per_cell_matches_the_declared_parameters() -> None:
    seeds: set[int] = set()
    gaussian_costs: list[float] = []
    for cell in DEFAULT_GRID:
        sample = next(iter(generate_cell(cell)))
        assert sample.cell == cell and sample.index == 0
        assert sample.generator_version == GENERATOR_VERSION
        assert sample.derived_seed not in seeds
        seeds.add(sample.derived_seed)
        instance, truth = sample.instance, sample.ground_truth
        n, r = cell.signal_count, cell.reason_count
        assert (len(instance.universe), len(instance.reasons)) == (n, r)
        assert {x.name for x in instance.reasons} == {
            f"F{i:02d}" for i in range(1, r + 1)
        }
        descriptions = {x.name: x.description.lower() for x in instance.reasons}
        for i, term in enumerate(
            (
                "header",
                "gpt",
                "pre-boot",
                "sector",
                "key material",
                "filesystem",
                "incomplete",
            ),
            start=1,
        ):
            assert term in descriptions[f"F{i:02d}"]
        assert all(descriptions[f"F{i:02d}"] for i in range(8, r + 1))
        assert truth <= instance.reasons and len(truth) == cell.modes
        assert {r.name for r in truth} <= {f"F{i:02d}" for i in range(1, 8)}
        for reason in truth:
            # The plant's own singleton pair is the only one naming the reason.
            (own,) = (p for p in instance.covering_pairs if reason in p.reason_set)
            assert own.reason_set == {reason}
        assert _cover(instance, truth) == instance.universe
        for reason in truth:
            assert _cover(instance, truth - {reason}) < instance.universe

        incidences: set[tuple[Signal, Reason]] = set()
        for pair in instance.covering_pairs:
            assert pair.covering_set and pair.covering_set <= instance.universe
            assert pair.reason_set and pair.reason_set <= instance.reasons
            if pair.reason_set & truth:
                assert len(pair.reason_set) == 1
            incidences.update(itertools.product(pair.covering_set, pair.reason_set))
        assert sum(reason in truth for _, reason in incidences) == n
        capacity = n * (r - 1)
        target = Decimal(str(cell.density)) * capacity
        assert len(incidences) - n == target.to_integral_value(rounding=ROUND_HALF_UP)
        observed = (len(incidences) - n) / capacity
        assert abs(observed - cell.density) <= 0.5 / capacity + 1e-15
        assert density(instance) == pytest.approx(observed)

        assert instance.costs.keys() == instance.reasons
        costs = instance.costs.values()
        assert all(c >= 0.000001 and round(c, 6) == c for c in costs)
        if cell.distribution == "uniform":
            assert all(0.5 <= c <= 2 for c in costs)
        elif cell.distribution == "gaussian":
            gaussian_costs.extend(costs)

    # Fixed seeds provide 4,725 Gaussian draws. Allow for sampling variation.
    assert statistics.fmean(gaussian_costs) == pytest.approx(1.25, abs=0.03)
    assert statistics.pstdev(gaussian_costs) == pytest.approx(0.3, abs=0.025)


def test_density_counts_distinct_incidences_in_overlapping_conjunctions() -> None:
    s, t = Signal("s"), Signal("t")
    a, b, c = Reason("a"), Reason("b"), Reason("c")
    example = SCPRInstance(
        frozenset({s, t}),
        frozenset({a, b, c}),
        [
            CoveringPair(frozenset({s, t}), frozenset({a, b})),
            CoveringPair(frozenset({s}), frozenset({a, c})),
        ],
    )
    # Five incidences, including (s, a) only once. Two are mandatory.
    assert density(example) == 3 / 4


@pytest.mark.parametrize("modes", [1, 2, 3])
@pytest.mark.parametrize("level", [0.1, 0.15, 0.6])
def test_adversarial_optimum_by_exhaustion(level: float, modes: int) -> None:
    cell = Cell(5, 7, level, "adversarial", modes, instances=1)
    (sample,) = generate_cell(cell)
    instance, truth = sample.instance, sample.ground_truth
    costs = instance.costs
    assert all(costs[r] == 1 for r in truth)
    (lure,) = (r for r in instance.reasons - truth if costs[r] != 2 * modes)
    decoy = frozenset({lure})
    if level == 0.1:
        assert costs[lure] == 0.01
        assert len(_cover(instance, decoy)) == min(3, 5 - modes)
        expected = truth
    else:
        # At 0.15 the exact half-up budget is 5, just enough for a full cover.
        assert costs[lure] == modes - 0.01
        assert _cover(instance, decoy) == instance.universe
        expected = decoy

    for size in range(1, instance.r + 1):
        for subset in itertools.combinations(instance.reasons, size):
            selected = frozenset(subset)
            if selected != expected and _cover(instance, selected) == instance.universe:
                assert sum(costs[r] for r in selected) > sum(costs[r] for r in expected)


def test_seed_is_local_and_independent_of_replication_count() -> None:
    state = random.getstate()
    cell = Cell(6, 8, 0.123456, "gaussian", 2, instances=3, seed=0)
    samples = list(generate_cell(cell))
    assert [s.index for s in samples] == [0, 1, 2]
    for s in samples:
        coordinates = f"0|6|8|0.123456|gaussian|2|{s.index}".encode("ascii")
        expected = int.from_bytes(hashlib.sha256(coordinates).digest()[:8], "big")
        assert s.derived_seed == derive_seed(cell, s.index) == expected
    for index in (-1, cell.instances):
        with pytest.raises(ValueError, match="index"):
            derive_seed(cell, index)
    first = next(iter(generate_cell(replace(cell, instances=1000))))
    assert first.instance == samples[0].instance
    other = next(iter(generate_cell(replace(cell, seed=2**64 - 1))))
    assert other.derived_seed != first.derived_seed and other.instance != first.instance
    assert random.getstate() == state


@pytest.mark.parametrize("change", ["rounding", "inexact_trap"])
def test_gaussian_costs_ignore_the_process_decimal_defaults(
    change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # decimal.Context() copies every field it is not given from DefaultContext.
    if change == "rounding":
        monkeypatch.setattr(DefaultContext, "rounding", ROUND_FLOOR)
    else:
        monkeypatch.setitem(DefaultContext.traps, Inexact, True)
    archive = hashlib.sha256()
    for cell in SMOKE_GRID:
        for sample in generate_cell(cell):
            archive.update((dumps_json(sample) + "\n").encode("utf-8"))
    assert archive.hexdigest() == (
        "06da6572afe6fce8f5fecf7c979e6e226ac07c0314207c1341637297db27defa"
    )


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("signal_count", 2),
        ("signal_count", 51),
        ("reason_count", 2),
        ("reason_count", 36),
        ("reason_count", 7.5),
        ("density", 0.099999),
        ("density", 0.600001),
        ("density", 0.1234567),
        ("density", float("nan")),
        ("density", float("inf")),
        ("density", "0.35"),
        ("distribution", "custom"),
        ("modes", 0),
        ("modes", 4),
        ("modes", True),
        ("instances", 0),
        ("instances", 1001),
        ("seed", -1),
        ("seed", 2**64),
    ],
)
def test_bad_coordinates_are_rejected(field: str, invalid: object) -> None:
    values = asdict(Cell(5, 7, 0.35, "uniform", 3))
    values[field] = invalid
    with pytest.raises(ValueError, match="."):
        Cell(**values)
