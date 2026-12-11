"""Deterministic structural SCPR samples for the Stream 1 parameter sweep.

The planted explanation is feasible by construction and always drawn from the
seven base failure modes F01-F07; the composite reasons F08-F35 only ever act
as distractors. A cheaper explanation can exist, particularly under the
adversarial distribution. See DESIGN.md.
"""

from __future__ import annotations

import hashlib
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


def _sample(cell: Cell, index: int) -> Sample:
    """Plant k unit-cost modes in adversarial cells and price rivals at 2k.

    A full-cover lure costs k - 0.01 and narrowly beats the plant. If the
    budget cannot cover all signals, a 0.01 lure wins the first greedy step
    but leaves a witness for every planted mode, making the lure redundant.

    The seeded generator is consumed in a fixed order: shuffle the base modes
    F01-F07 and plant the first k; shuffle the remaining base modes together
    with F08 onward to order the distractors; shuffle the signals; draw one
    uniform or Gaussian cost per reason, planted reasons first and then the
    distractors in their shuffled order; finally spend the incidence budget.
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
    pairs: list[CoveringPair] = []
    if cell.distribution == "uniform":
        costs = {r: round(0.5 + 1.5 * rng.random(), 6) for r in planted + distractors}
    elif cell.distribution == "gaussian":
        costs = {r: _gaussian(rng) for r in planted + distractors}
    else:
        lure = distractors.pop()
        full_cover = budget >= len(signals)
        covered = signals if full_cover else signals[cell.modes :][:budget]
        pairs.append(CoveringPair(frozenset(covered), frozenset([lure])))
        budget -= len(covered)
        costs = dict.fromkeys(planted, 1.0)
        costs.update(dict.fromkeys(distractors, 2.0 * cell.modes))
        costs[lure] = cell.modes - 0.01 if full_cover else 0.01

    pairs.extend(_pairs(signals, planted, distractors, budget, rng))
    pairs.sort(key=pair_key)
    instance = SCPRInstance(frozenset(signals), frozenset(reasons), pairs, costs)
    return Sample(cell, index, seed, GENERATOR_VERSION, frozenset(planted), instance)


def generate_cell(cell: Cell) -> Iterator[Sample]:
    """Yield independently seeded samples in ascending replicate order."""
    for index in range(cell.instances):
        yield _sample(cell, index)
