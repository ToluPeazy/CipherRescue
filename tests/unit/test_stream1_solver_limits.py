"""Reproduce pre-existing solver limits relevant to weighted SCPR archives."""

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
