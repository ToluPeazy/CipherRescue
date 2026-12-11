"""Independent checks of the Stream 1 grid and planted SCPR construction."""

from __future__ import annotations

import hashlib
import itertools
import math
import random
import statistics
from dataclasses import asdict, replace
from decimal import ROUND_FLOOR, ROUND_HALF_UP, Decimal, DefaultContext, Inexact
from fractions import Fraction

import pytest

from cipherrescue.scpr.lp_solver import solve_lp
from cipherrescue.scpr.types import CoveringPair, Reason, SCPRInstance, Signal
from cipherrescue.stream1.grid import DEFAULT_GRID, SMOKE_GRID
from cipherrescue.stream1.parametric import (
    GENERATOR_VERSION,
    Cell,
    Sample,
    _plan,
    _split,
    _trap_cost,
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


_SMALL = [
    Cell(n, 7, level, "adversarial", modes, instances=2)
    for n in (5, 10, 20)
    for level in (0.1, 0.15, 0.35, 0.6)
    for modes in (1, 2, 3)
]
_ADVERSARIAL = [cell for cell in DEFAULT_GRID if cell.distribution == "adversarial"]
# Trap priority removes the gadget from ten r = 7, k = 3 cells; 107 have none.
_GADGET_CELLS = 118


def _id(cell: Cell) -> str:
    return f"n{cell.signal_count}-r{cell.reason_count}-d{cell.density}-k{cell.modes}"


@pytest.mark.parametrize("cell", _SMALL, ids=_id)
def test_adversarial_plant_is_the_unique_optimum_by_exhaustion(cell: Cell) -> None:
    for sample in generate_cell(cell):
        instance, truth = sample.instance, sample.ground_truth
        costs = instance.costs
        plant = math.fsum(costs[r] for r in truth)
        assert plant == cell.modes
        for size in range(1, instance.r + 1):
            for subset in itertools.combinations(instance.reasons, size):
                selected = frozenset(subset)
                if (
                    selected != truth
                    and _cover(instance, selected) == instance.universe
                ):
                    assert math.fsum(costs[r] for r in selected) > plant


def _structure(sample: Sample) -> bool:
    """Check the witness and gadget argument; return whether a gadget exists.

    A cover without a planted reason must either pay for a filler (2k > k)
    or, in the one gadget block, buy at least two 0.6 reasons (1.2 > 1).
    """
    instance, truth, k = sample.instance, sample.ground_truth, sample.cell.modes
    costs, pairs = instance.costs, instance.covering_pairs
    fillers = {r for r in instance.reasons if costs[r] == 2 * k}
    cheap = instance.reasons - truth - fillers
    assert all(costs[r] == 1 for r in truth)
    assert all(0 < costs[r] < 1 for r in cheap)
    for pair in pairs:
        if len(pair.reason_set) > 1:
            # Conjunctions are one cheap reason and the reserved filler.
            assert len(pair.reason_set) == 2 and len(pair.reason_set & fillers) >= 1
            assert not pair.reason_set & truth
    blocks = [p.covering_set for p in pairs if p.reason_set <= truth]
    assert len(blocks) == k and set().union(*blocks) == instance.universe
    assert sum(map(len, blocks)) == instance.n
    gadgets = 0
    for block in blocks:
        rivals = [p for p in pairs if p.reason_set <= cheap and p.covering_set & block]
        if block - {s for p in rivals for s in p.covering_set}:
            continue  # a witness: no cheap pair covers it
        gadgets += 1
        assert len(rivals) == 3 and all(p.covering_set < block for p in rivals)
        assert all(costs[r] == 0.6 for p in rivals for r in p.reason_set)
    assert gadgets <= 1
    return gadgets == 1


def _greedy(instance: SCPRInstance) -> frozenset[Reason]:
    """Pick the pair with the least added cost per newly covered signal."""
    chosen: frozenset[Reason] = frozenset()
    covered: set[Signal] = set()
    while covered != instance.universe:
        _, _, _, pair = min(
            (
                sum(map(Fraction, (instance.costs[r] for r in p.reason_set - chosen)))
                / len(p.covering_set - covered),
                sorted(r.name for r in p.reason_set),
                sorted(s.name for s in p.covering_set),
                p,
            )
            for p in instance.covering_pairs
            if p.covering_set - covered
        )
        chosen |= pair.reason_set
        covered = _cover(instance, chosen)
    return chosen


@pytest.mark.parametrize("cell", _ADVERSARIAL, ids=_id)
def test_adversarial_structure_misleads_greedy_and_the_lp(cell: Cell) -> None:
    sample = next(iter(generate_cell(cell)))
    instance = sample.instance
    gadget = _structure(sample)
    # Every grid cell has at least one trap or a gadget below the plant's price.
    costs = instance.costs
    assert any(all(costs[r] < 1 for r in p.reason_set) for p in instance.covering_pairs)
    chosen = _greedy(instance)
    assert math.fsum(costs[r] for r in chosen) > cell.modes
    if gadget:
        assert solve_lp(instance).objective < cell.modes - 0.05


def test_allocation_spends_every_adversarial_budget_exactly() -> None:
    gadgets = 0
    for cell in _ADVERSARIAL:
        n, r, k = cell.signal_count, cell.reason_count, cell.modes
        blocks = tuple(len(range(j, n, k)) for j in range(k))
        target = Decimal(str(cell.density)) * n * (r - 1)
        budget = int(target.to_integral_value(rounding=ROUND_HALF_UP))
        plan = _plan(blocks, budget, r)
        gadget = 0 if plan.gadget is None else 2 * blocks[plan.gadget]
        assert gadget + sum(plan.allowances) + plan.fillers == budget
        cheap = (0 if plan.gadget is None else 3) + sum(map(len, plan.traps))
        assert cheap <= r - k - 1
        # Filler singletons, then conjunctions with a cheap reason, absorb the rest.
        assert plan.fillers <= n * (r - k) - gadget - sum(plan.allowances)
        rows = zip(blocks, plan.allowances, plan.traps, strict=True)
        for j, (m, a, sizes) in enumerate(rows):
            assert sum(sizes) == a and all(size > 0 for size in sizes)
            assert bool(a) == bool(sizes)
            assert a == 0 if j == plan.gadget else a <= m - 1
        if plan.gadget is not None:
            gadgets += 1
            needy = sum(m > 1 for j, m in enumerate(blocks) if j != plan.gadget)
            assert k >= 2 and blocks[plan.gadget] >= 3 and budget >= gadget
            assert r - k - 4 >= needy
    assert (gadgets, len(_ADVERSARIAL)) == (_GADGET_CELLS, 225)


def test_allocation_refuses_budgets_it_cannot_spend() -> None:
    with pytest.raises(ValueError, match="non-planted"):
        _plan((5,), 31, 7)
    assert _plan((5,), 30, 7).fillers == 26
    # Four blocks need four traps but only two cheap reasons exist.
    with pytest.raises(ValueError, match="no cheap reason"):
        _plan((2, 2, 2, 2), 4, 7)


def test_trap_sizes_and_prices() -> None:
    assert _split(5, 4, 4) == (Fraction(77, 60), (1, 1, 1, 1))
    assert _split(5, 4, 2) == (Fraction(11, 10), (3, 1))
    # (2, 2) and (3, 1) tie at 5/6; the smaller tuple wins.
    assert _split(6, 4, 2) == (Fraction(5, 6), (2, 2))
    for remaining in range(2, 51):
        for size in range(1, remaining):
            exact = Decimal(99 * size) / Decimal(100 * remaining)
            rounded = exact.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
            assert _trap_cost(size, remaining) == float(rounded)
    assert _trap_cost(3, 32) == 0.092813  # half up, where half even gives ...812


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
        "6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da"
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
