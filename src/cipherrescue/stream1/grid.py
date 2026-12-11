"""Stream 1 grid levels, ordered by cell coordinates for stable traversal."""

from .parametric import Cell

DEFAULT_GRID = tuple(
    Cell(n, r, density, distribution, modes)
    for n in (5, 10, 20, 35, 50)
    for r in (7, 14, 21, 28, 35)
    for density in (0.1, 0.35, 0.6)
    for distribution in ("adversarial", "gaussian", "uniform")
    for modes in (1, 2, 3)
)

SMOKE_GRID = (
    Cell(5, 7, 0.1, "adversarial", 3, instances=2),
    Cell(10, 14, 0.35, "uniform", 2, instances=2),
    Cell(20, 21, 0.6, "gaussian", 1, instances=2),
)
