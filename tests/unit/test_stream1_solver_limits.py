"""Reproduce pre-existing solver limits relevant to weighted SCPR archives."""

import math
from itertools import combinations

import pytest

from cipherrescue.scpr._thesis_instance import from_instance
from cipherrescue.scpr.engine import SCPRSolver
from cipherrescue.scpr.lp_solver import solve_ilp
from cipherrescue.scpr.types import CoveringPair, Reason, SCPRInstance, Signal


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="Reduction leaves a forced reason in a remaining AND pair, causing fallback",
)
def test_forced_reason_in_another_pair_preserves_exact_solve() -> None:
    """After S forces A, choosing B should cover T for less than choosing C."""
    s, t = Signal("S"), Signal("T")
    a, b, c = Reason("A"), Reason("B"), Reason("C")
    instance = SCPRInstance(
        frozenset({s, t}),
        frozenset({a, b, c}),
        [
            CoveringPair(frozenset({s}), frozenset({a})),
            CoveringPair(frozenset({t}), frozenset({a, b})),
            CoveringPair(frozenset({t}), frozenset({c})),
        ],
        {a: 1.0, b: 1.0, c: 2.0},
    )
    solution = SCPRSolver().solve(instance)
    assert solution.solver_phase in {"reduction", "ilp"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="The low-level ILP result rounds the objective to an integer",
)
def test_low_level_ilp_preserves_fractional_cost() -> None:
    """The cheaper single-reason explanation costs exactly three quarters."""
    signals = frozenset({Signal("S")})
    a, b = Reason("A"), Reason("B")
    instance = SCPRInstance(
        signals,
        frozenset({a, b}),
        [CoveringPair(signals, frozenset({r})) for r in (a, b)],
        {a: 0.75, b: 1.5},
    )
    assert solve_ilp(from_instance(instance)).objective_value == 0.75


# Reviewer's near-tie instance: all six costs lie within 1e-3 of 10, so the two
# cheapest covers differ by less than the solver's default relative MIP gap.
_NEAR_TIE_COSTS = {
    "F0": 10.000171,
    "F1": 10.00081,
    "F2": 10.000553,
    "F3": 10.000328,
    "F4": 10.000585,
    "F5": 10.000025,
}
_NEAR_TIE_PAIRS = (
    ("S0 S1 S10 S5", "F2"),
    ("S2 S3 S4", "F3"),
    ("S10 S2 S5 S6", "F5"),
    ("S10 S2 S5 S7", "F1"),
    ("S5 S6 S7 S9", "F1"),
    ("S3 S7", "F0"),
    ("S0 S1 S2 S3", "F5"),
    ("S3 S9", "F0"),
    ("S0 S4 S5 S6 S7", "F4"),
    ("S2 S6 S7 S8 S9", "F1 F2"),
    ("S0 S10 S9", "F0"),
    ("S0 S10 S2", "F3"),
    ("S6 S9", "F1"),
    ("S1 S3 S5 S8", "F2 F4"),
    ("S0 S4 S5 S8", "F0"),
    ("S5 S8", "F1"),
    ("S10 S4 S9", "F3"),
    ("S3 S5 S7", "F4"),
    ("S0", "F5"),
    ("S0 S6 S7 S8", "F0"),
    ("S3", "F1"),
    ("S1 S3 S6 S7", "F3"),
    ("S2", "F1"),
    ("S4 S5", "F3"),
    ("S8", "F4 F5"),
    ("S4 S7", "F3"),
    ("S0 S10 S3 S4 S9", "F5"),
    ("S2", "F1 F5"),
    ("S0 S10 S8", "F0"),
    ("S6", "F0"),
    ("S1 S3 S4 S5 S8", "F0 F1"),
    ("S3 S4 S5 S7 S9", "F4"),
)


def _near_tie() -> SCPRInstance:
    """Eleven signals and six reasons, with pairs in the reviewer's order."""
    reasons = {name: Reason(name) for name in _NEAR_TIE_COSTS}
    return SCPRInstance(
        frozenset(Signal(f"S{i}") for i in range(11)),
        frozenset(reasons.values()),
        [
            CoveringPair(
                frozenset(Signal(name) for name in signals.split()),
                frozenset(reasons[name] for name in needed.split()),
            )
            for signals, needed in _NEAR_TIE_PAIRS
        ],
        {reasons[name]: cost for name, cost in _NEAR_TIE_COSTS.items()},
    )


def _covers(instance: SCPRInstance, selected: frozenset[Reason]) -> bool:
    """Apply AND semantics: a pair counts only if all its reasons are selected."""
    covered = {
        signal
        for pair in instance.covering_pairs
        if pair.reason_set <= selected
        for signal in pair.covering_set
    }
    return covered == instance.universe


def test_near_tie_optimum_by_enumeration() -> None:
    """Enumerating all 64 subsets fixes the optimum independently of HiGHS."""
    instance = _near_tie()
    reasons = sorted(instance.reasons, key=lambda reason: reason.name)
    covers = [
        frozenset(chosen)
        for size in range(len(reasons) + 1)
        for chosen in combinations(reasons, size)
        if _covers(instance, frozenset(chosen))
    ]
    best = min(covers, key=lambda chosen: math.fsum(instance.costs[r] for r in chosen))
    assert sorted(reason.name for reason in best) == ["F0", "F5"]
    assert math.fsum(instance.costs[r] for r in best) == pytest.approx(
        20.000196, abs=1e-9
    )


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="HiGHS stops at its default relative MIP gap of 1e-4 and reports optimal",
)
def test_exact_phase_returns_the_optimum_of_a_near_tie() -> None:
    """Phase ilp returns F0 and F3 at 20.000499, 0.0015 percent above optimal."""
    solution = SCPRSolver().solve(_near_tie())
    assert solution.objective_value == pytest.approx(20.000196, abs=1e-9)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="The greedy fallback credits an AND pair once any one of its reasons is in",
)
def test_greedy_fallback_returns_a_cover_under_and_semantics() -> None:
    """The forced-reason limit above sends this instance to the greedy fallback.

    Greedy picks B for T and W, but W needs B AND D, so W stays uncovered.
    """
    s, t, w = Signal("S"), Signal("T"), Signal("W")
    a, b, c, d = Reason("A"), Reason("B"), Reason("C"), Reason("D")
    instance = SCPRInstance(
        frozenset({s, t, w}),
        frozenset({a, b, c, d}),
        [
            CoveringPair(frozenset({s}), frozenset({a})),
            CoveringPair(frozenset({t}), frozenset({a, b})),
            CoveringPair(frozenset({t}), frozenset({c})),
            CoveringPair(frozenset({w}), frozenset({b, d})),
            CoveringPair(frozenset({w}), frozenset({c})),
        ],
        {a: 1.0, b: 0.1, c: 5.0, d: 3.0},
    )
    assert _covers(instance, SCPRSolver().solve(instance).optimal_reasons)
