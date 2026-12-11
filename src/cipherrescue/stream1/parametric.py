"""Deterministic structural SCPR samples for the Stream 1 parameter sweep.

The planted explanation is feasible by construction and always drawn from the
seven base failure modes F01-F07; the composite reasons F08-F35 only ever act
as distractors, and no pair other than a planted reason's own names it. Under
uniform and Gaussian costs a cheaper explanation can exist. Under adversarial
costs the plant is the unique optimum, built to mislead greedy search and, in
gadget cells, the LP relaxation. See DESIGN.md.
"""

from __future__ import annotations

import hashlib
import math
import random
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import (
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from fractions import Fraction
from functools import cache
from itertools import combinations, product
from typing import TypeVar

from ..scpr.types import CoveringPair, Reason, SCPRInstance, Signal

GENERATOR_VERSION = 2
_T = TypeVar("_T")


def _taxonomy() -> tuple[Reason, ...]:
    """Extend the seven base modes with all pairs and seven cyclic triples."""
    descriptions = [
        "Corrupted encryption header",
        "Damaged MBR/GPT",
        "Corrupted pre-boot authentication (PBA)",
        "Physical sector degradation",
        "Key material loss",
        "Filesystem corruption post-decrypt",
        "Incomplete encryption process",
    ]
    base = [f"F{i:02d}" for i in range(1, 8)]
    descriptions.extend(f"Concurrent {a} + {b}" for a, b in combinations(base, 2))
    for i in range(7):
        descriptions.append("Composite " + " + ".join((base + base)[i : i + 3]))
    return tuple(Reason(f"F{i:02d}", text) for i, text in enumerate(descriptions, 1))


_REASONS = _taxonomy()


def _integer(name: str, value: int, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


@dataclass(frozen=True, order=True)
class Cell:
    """A bounded Stream 1 cell. Counts below 20 are for development only."""

    signal_count: int
    reason_count: int
    density: float
    distribution: str
    modes: int
    instances: int = 20
    seed: int = 42

    def __post_init__(self) -> None:
        _integer("signal_count", self.signal_count, 5, 50)
        _integer("reason_count", self.reason_count, 7, 35)
        _integer("modes", self.modes, 1, 3)
        _integer("instances", self.instances, 1, 1000)
        _integer("seed", self.seed, 0, 2**64 - 1)
        if (
            type(self.density) is not float
            or not 0.1 <= self.density <= 0.6
            or round(self.density, 6) != self.density
        ):
            raise ValueError("density must be in [0.1, 0.6] with at most six decimals")
        if self.distribution not in ("uniform", "gaussian", "adversarial"):
            raise ValueError("distribution must be uniform, gaussian or adversarial")


@dataclass(frozen=True)
class Sample:
    """One instance, its planted explanation and its reproduction metadata."""

    cell: Cell
    index: int
    derived_seed: int
    generator_version: int
    ground_truth: frozenset[Reason]
    instance: SCPRInstance


def derive_seed(cell: Cell, index: int) -> int:
    """Return the first 64 SHA-256 bits for this zero-based replicate.

    Exclude the replication count so extending a cell preserves its prefix.
    """
    _integer("index", index, 0, cell.instances - 1)
    key = (
        f"{cell.seed}|{cell.signal_count}|{cell.reason_count}|{cell.density:.6f}|"
        f"{cell.distribution}|{cell.modes}|{index}"
    )
    return int.from_bytes(hashlib.sha256(key.encode("ascii")).digest()[:8], "big")


def density(instance: SCPRInstance) -> float:
    """Measure distinct extra incidences, including every factor of an AND.

    Let I be the cardinality of the union of A_i x R_i over all pairs.
    For n signals and r reasons, D = (I - n) / (n * (r - 1)). Subtracting
    one mandatory incidence per signal makes 0.1 reachable even at r = 7.
    Nearest-integer budgets give absolute error at most 0.5 / (n * (r - 1)).
    """
    if not instance.n or instance.r < 2:
        raise ValueError("density requires signals and at least two reasons")
    incidences = {
        (signal, reason)
        for pair in instance.covering_pairs
        for signal in pair.covering_set
        for reason in pair.reason_set
    }
    return (len(incidences) - instance.n) / (instance.n * (instance.r - 1))


def pair_key(pair: CoveringPair) -> tuple[list[str], list[str]]:
    """Return the archive order for a covering pair."""
    return (
        sorted(s.name for s in pair.covering_set),
        sorted(r.name for r in pair.reason_set),
    )


def _shuffle(items: list[_T], rng: random.Random) -> None:
    # Fisher-Yates using only Random.random(), Python's stable draw primitive.
    for i in range(len(items) - 1, 0, -1):
        j = int(rng.random() * (i + 1))
        items[i], items[j] = items[j], items[i]


def _gaussian(rng: random.Random) -> float:
    """Marsaglia polar N(1.25, 0.3²), rounded and floored at one millionth."""
    # Decimal ln/sqrt avoid platform libm variation. Context() copies omitted
    # fields from the mutable process-wide DefaultContext, so set every field:
    # Python's documented defaults, except the precision.
    context = Context(
        prec=36,
        rounding=ROUND_HALF_EVEN,
        Emin=-999_999,
        Emax=999_999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    with localcontext(context):
        while True:
            x = Decimal.from_float(2 * rng.random() - 1)
            y = Decimal.from_float(2 * rng.random() - 1)
            radius = x * x + y * y
            if 0 < radius < 1:
                z = x * (-2 * radius.ln() / radius).sqrt()
                cost = Decimal("1.25") + Decimal("0.3") * z
                return max(0.000001, float(round(cost, 6)))


def _pairs(
    signals: list[Signal],
    planted: list[Reason],
    distractors: list[Reason],
    budget: int,
    rng: random.Random,
) -> list[CoveringPair]:
    """Spend the remaining incidence budget without replacement."""
    groups: dict[frozenset[Reason], set[Signal]] = defaultdict(set)
    for i, reason in enumerate(planted):
        groups[frozenset([reason])].update(signals[i :: len(planted)])

    candidates = list(product(signals, distractors))
    _shuffle(candidates, rng)
    by_signal: dict[Signal, list[Reason]] = defaultdict(list)
    for signal, reason in candidates[:budget]:
        by_signal[signal].append(reason)
    for signal, reasons in by_signal.items():
        # Join the first two incidences at each signal when available.
        groups[frozenset(reasons[:2])].add(signal)
        for reason in reasons[2:]:
            groups[frozenset([reason])].add(signal)

    return [
        CoveringPair(frozenset(covered), required)
        for required, covered in groups.items()
    ]


@dataclass(frozen=True)
class _Plan:
    """How an adversarial cell spends its extra-incidence budget."""

    gadget: int | None
    allowances: tuple[int, ...]
    traps: tuple[tuple[int, ...], ...]
    fillers: int


def _deal(limits: list[int], amount: int) -> tuple[list[int], int]:
    """Deal one unit per round, in index order, to entries below their limit."""
    dealt = [0] * len(limits)
    while amount and any(d < limit for d, limit in zip(dealt, limits, strict=True)):
        for i, limit in enumerate(limits):
            if amount and dealt[i] < limit:
                dealt[i] += 1
                amount -= 1
    return dealt, amount


@cache
def _split(
    remaining: int, allowance: int, count: int
) -> tuple[Fraction, tuple[int, ...]]:
    """Split an allowance into count trap sizes maximising sum size / remaining.

    Trap j covers size_j of the block's remaining uncovered signals. Ties go
    to the lexicographically smallest size tuple. Exact, so platform neutral.
    """
    if count == 1:
        return Fraction(allowance, remaining), (allowance,)
    value, rest = _split(remaining - 1, allowance - 1, count - 1)
    best = value + Fraction(1, remaining), (1, *rest)
    for first in range(2, allowance - count + 2):
        value, rest = _split(remaining - first, allowance - first, count - 1)
        value += Fraction(first, remaining)
        if value > best[0]:
            best = value, (first, *rest)
    return best


def _plan(blocks: tuple[int, ...], budget: int, reason_count: int) -> _Plan:
    """Allocate an adversarial budget to a gadget, then traps, then fillers.

    Blocks are the planted modes' signal counts. One distractor is always a
    filler; the rest are cheap reasons for the gadget (three) and the traps.
    """
    k, n = len(blocks), sum(blocks)
    if budget > n * (reason_count - k):
        raise ValueError("budget exceeds the incidences of non-planted reasons")
    cheap = reason_count - k - 1
    gadget = None
    sizes = [(m, j) for j, m in enumerate(blocks) if m >= 3]
    if k >= 2 and sizes:
        m, j = min(sizes)
        needy = sum(1 for i, size in enumerate(blocks) if i != j and size > 1)
        if budget >= 2 * m and cheap - 3 >= needy:
            gadget = j
    spent = 0 if gadget is None else 2 * blocks[gadget]
    needs = [0 if j == gadget else m - 1 for j, m in enumerate(blocks)]
    allowances, fillers = _deal(needs, budget - spent)
    counts, _ = _deal(allowances, cheap - (0 if gadget is None else 3))
    if any(a and not q for a, q in zip(allowances, counts, strict=True)):
        raise ValueError("a trap allowance has no cheap reason to spend it")
    traps = tuple(
        _split(m, a, q)[1] if q else ()
        for m, a, q in zip(blocks, allowances, counts, strict=True)
    )
    return _Plan(gadget, tuple(allowances), traps, fillers)


def _trap_cost(size: int, remaining: int) -> float:
    """Return 0.99 * size / remaining, rounded half up to six places."""
    micros = math.floor(Fraction(99 * size, 100 * remaining) * 10**6 + Fraction(1, 2))
    return float(Fraction(micros, 10**6))


def _adversarial(
    signals: list[Signal],
    planted: list[Reason],
    distractors: list[Reason],
    budget: int,
    rng: random.Random,
) -> tuple[list[CoveringPair], dict[Reason, float]]:
    """Build the plant, the gadget, the traps and the fillers for one sample.

    Plant j covers block signals[j::k] at cost 1.0. The gadget block has no
    witness: 0.6 reasons cover its thirds X+Y, Y+Z and Z+X, so the LP pays
    0.9 where every integer cover without the plant pays 1.2. In every other
    block the first signal is a witness that no cheap reason covers, and trap
    j covers the next size_j signals at 0.99 * size_j / remaining, just below
    the plant's price per signal, so greedy buys traps before the plant.
    Fillers cost 2k: singletons first, then, once every filler covers every
    signal, conjunctions of one cheap reason with the reserved last filler.
    """
    k = len(planted)
    blocks = [signals[j::k] for j in range(k)]
    plan = _plan(tuple(map(len, blocks)), budget, k + len(distractors))
    pairs = [
        CoveringPair(frozenset(block), frozenset([reason]))
        for block, reason in zip(blocks, planted, strict=True)
    ]
    costs = dict.fromkeys(planted, 1.0)
    cheap: dict[Reason, set[Signal]] = {}
    pool = iter(distractors)
    if plan.gadget is not None:
        block = blocks[plan.gadget]
        thirds = block[0::3], block[1::3], block[2::3]
        for first, second in ((0, 1), (1, 2), (2, 0)):
            reason = next(pool)
            cheap[reason] = set(thirds[first] + thirds[second])
            costs[reason] = 0.6
    for block, sizes in zip(blocks, plan.traps, strict=True):
        start, remaining = 1, len(block)
        for size in sizes:
            reason = next(pool)
            cheap[reason] = set(block[start : start + size])
            costs[reason] = _trap_cost(size, remaining)
            start, remaining = start + size, remaining - size
    pairs.extend(
        CoveringPair(frozenset(covered), frozenset([reason]))
        for reason, covered in cheap.items()
    )

    fillers = list(pool)
    costs.update(dict.fromkeys(fillers, 2.0 * k))
    candidates = list(product(signals, fillers))
    extra = plan.fillers - len(candidates)
    if extra <= 0:
        _shuffle(candidates, rng)
        candidates = candidates[: plan.fillers]
    groups: dict[Reason, list[Signal]] = defaultdict(list)
    for signal, reason in candidates:
        groups[reason].append(signal)
    pairs.extend(
        CoveringPair(frozenset(covered), frozenset([reason]))
        for reason, covered in groups.items()
    )
    if extra > 0:
        # Planted reasons never join: the reduction forces them by witness.
        spare = [
            (signal, reason)
            for signal in signals
            for reason, covered in cheap.items()
            if signal not in covered
        ]
        _shuffle(spare, rng)
        joined: dict[Reason, list[Signal]] = defaultdict(list)
        for signal, reason in spare[:extra]:
            joined[reason].append(signal)
        pairs.extend(
            CoveringPair(frozenset(covered), frozenset([reason, fillers[-1]]))
            for reason, covered in joined.items()
        )
    return pairs, costs


def _sample(cell: Cell, index: int) -> Sample:
    """Plant k base modes and spend the budget as the distribution dictates.

    Uniform and Gaussian cells draw one cost per reason and spend the budget
    on distractor incidences. Adversarial cells price the plant at 1.0 and add
    a gadget, greedy traps and 2k fillers (see _adversarial), so the plant is
    the unique optimum. The gadget needs k >= 2, a block of at least three
    signals (the smallest, lowest index on ties), budget for its 2|block|
    incidences and, after its three reasons, one cheap reason for every other
    block with room for a trap. Otherwise traps take priority and there is no
    gadget; k = 1 never has one, so its single block keeps its witness and the
    largest greedy ratio. On DEFAULT_GRID 118 of the 225 adversarial cells
    have a gadget and 107 do not; trap priority removes it from ten r = 7,
    k = 3 cells (n = 10 and 20 at every density, n = 35 and 50 at 0.35 and
    0.6), where its three reasons would leave too few for the traps.

    The seeded generator is consumed in a fixed order: shuffle the base modes
    F01-F07 and plant the first k; shuffle the remaining base modes together
    with F08 onward to order the distractors; shuffle the signals. Uniform and
    Gaussian cells then draw one cost per reason, planted reasons first and
    then the distractors in order, and spend the budget. Adversarial cells
    shuffle the filler incidences and, only when every filler covers every
    signal, the conjunction candidates.
    """
    seed = derive_seed(cell, index)
    rng = random.Random(seed)  # noqa: S311 - reproducible synthetic data
    reasons = list(_REASONS[: cell.reason_count])
    signals = [
        Signal(f"S{i:02d}", f"Synthetic FDE observation {i}")
        for i in range(1, cell.signal_count + 1)
    ]
    base = reasons[:7]
    _shuffle(base, rng)
    planted = base[: cell.modes]
    distractors = base[cell.modes :] + reasons[7:]
    _shuffle(distractors, rng)
    _shuffle(signals, rng)

    # Integer half-up rounding of d * n * (r - 1) at the archive precision.
    capacity = cell.signal_count * (cell.reason_count - 1)
    budget = (round(cell.density * 1_000_000) * capacity + 500_000) // 1_000_000
    if cell.distribution == "adversarial":
        pairs, costs = _adversarial(signals, planted, distractors, budget, rng)
    else:
        if cell.distribution == "uniform":
            costs = {
                r: round(0.5 + 1.5 * rng.random(), 6) for r in planted + distractors
            }
        else:
            costs = {r: _gaussian(rng) for r in planted + distractors}
        pairs = _pairs(signals, planted, distractors, budget, rng)
    pairs.sort(key=pair_key)
    instance = SCPRInstance(frozenset(signals), frozenset(reasons), pairs, costs)
    return Sample(cell, index, seed, GENERATOR_VERSION, frozenset(planted), instance)


def generate_cell(cell: Cell) -> Iterator[Sample]:
    """Yield independently seeded samples in ascending replicate order."""
    for index in range(cell.instances):
        yield _sample(cell, index)
