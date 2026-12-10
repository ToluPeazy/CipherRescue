"""Verify Stream 1 SCPR solutions and record a resumable local run.

Use python -m cipherrescue.stream1.benchmark --smoke --out stream1-output.
Omitting --smoke requests the entire research grid. See docs/stream1/DESIGN.md.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, fields
from importlib import import_module
from pathlib import Path
from time import perf_counter
from typing import BinaryIO, Literal

import scipy

from .. import __version__
from ..scpr.engine import SCPRSolver
from ..scpr.types import Reason, SCPRSolution
from ._run_files import append_result, prepare, read_result, staged
from .grid import DEFAULT_GRID, SMOKE_GRID
from .parametric import GENERATOR_VERSION, Cell, Sample, generate_cell
from .serialization import canonical_json, dumps_json, dumps_text

_TOL = 1e-9
_EXACT_PHASES = ("reduction", "ilp")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_COUNTS = ("c1", "c2_review", "c3", "certified")


def evaluate(
    solution: SCPRSolution, ground_truth: frozenset[Reason]
) -> dict[str, object]:
    """Check activated pairs, signed candidate-minus-LP gap and planted set.

    An exact phase can certify the integer optimum with a positive gap.
    An approximate phase never certifies it, even with a tight bound.
    A feasible plant witnesses an error if the claimed optimum costs more.
    """
    instance = solution.instance
    selected = solution.optimal_reasons
    covered = {
        signal
        for pair in instance.covering_pairs
        if pair.reason_set <= selected
        for signal in pair.covering_set
    }
    c1 = instance.universe <= covered
    planted_cost = math.fsum(instance.costs[r] for r in ground_truth)
    cost = math.fsum(instance.costs[r] for r in selected & instance.reasons)
    objective = solution.objective_value
    bound = solution.lp_lower_bound
    delta = objective - bound
    valid = (
        c1
        and selected <= instance.reasons
        and abs(objective - cost) <= _TOL
        and cost <= planted_cost + _TOL
    )
    certified = (
        solution.solver_phase in _EXACT_PHASES
        and valid
        and bound >= -_TOL
        and delta >= -_TOL
    )
    c3 = selected == ground_truth
    classification = None
    if not c3:
        classification = (
            "equal or cheaper alternative explanation"
            if valid
            else "solver or engine error"
        )
    return {
        "c1": c1,
        "delta": delta,
        "c2_review": not certified or abs(delta) > _TOL or bound <= 0,
        "certified": certified,
        "c3": c3,
        "c3_classification": classification,
        "phase": solution.solver_phase,
        "objective": objective,
        "lp_lower_bound": bound,
        "planted_cost": planted_cost,
        "selected": sorted(r.name for r in selected),
    }


def _git_commit(root: Path) -> str | None:
    """Read detached HEAD, loose and packed refs without invoking Git."""
    git = root / ".git"
    if not git.is_dir():
        return None
    head = (git / "HEAD").read_text(encoding="utf-8").strip()
    if head.startswith("ref: refs/"):
        ref = head.removeprefix("ref: ")
        if ".." in ref or not re.fullmatch(r"refs/[-a-zA-Z0-9_./]+", ref):
            return None
        if (git / ref).is_file():
            head = (git / ref).read_text(encoding="ascii").strip()
        elif (git / "packed-refs").is_file():
            with (git / "packed-refs").open(encoding="utf-8") as packed:
                for line in packed:
                    if line.rstrip().endswith(" " + ref):
                        head = line.partition(" ")[0]
                        break
    return head if _COMMIT.fullmatch(head) else None


def _highs_version() -> str | None:
    """Query SciPy's bundled library, which has no public version API."""
    try:
        core = import_module("scipy.optimize._highspy._core")
        return str(core._Highs().version())
    except (ImportError, AttributeError):
        return None


def _manifest(
    grid: tuple[Cell, ...], smoke: bool, git_commit: str | None
) -> dict[str, object]:
    revision = _git_commit(Path(__file__).resolve().parents[3])
    if git_commit is not None and (
        not _COMMIT.fullmatch(git_commit) or revision not in {None, git_commit}
    ):
        raise ValueError("Expected a full lowercase Git commit matching the checkout")
    cells = canonical_json([asdict(cell) for cell in grid], precision=6)
    return {
        "schema_version": 1,
        "generator_version": GENERATOR_VERSION,
        "package_version": __version__,
        "git_commit": revision or git_commit,
        "python_version": sys.version.split()[0],
        "scipy_version": scipy.__version__,
        "highs_version": _highs_version(),
        "platform": sys.platform,
        "grid_hash": hashlib.sha256(cells.encode()).hexdigest(),
        "smoke": smoke,
        "cells": len(grid),
        "instances": sum(cell.instances for cell in grid),
    }


def _result(
    journal: BinaryIO, solver: SCPRSolver, cell_id: str, sample: Sample
) -> dict[str, object]:
    identity = {
        "cell_id": cell_id,
        "instance_id": f"{cell_id}-{sample.index:04d}",
        "index": sample.index,
        "derived_seed": sample.derived_seed,
    }
    saved = read_result(journal)
    if saved is not None:
        if any(saved.get(key) != value for key, value in identity.items()):
            raise ValueError("Unexpected or duplicate instance in results")
        if saved.get("certified") and saved.get("phase") not in _EXACT_PHASES:
            raise ValueError("Invalid certification of a non-exact solver phase")
        return saved
    start = perf_counter()
    solution = solver.solve(sample.instance)
    elapsed = perf_counter() - start
    row = {
        **identity,
        **evaluate(solution, sample.ground_truth),
        "wall_seconds": elapsed,
    }
    append_result(journal, row)
    return row


def run(
    out: Path,
    *,
    smoke: bool = False,
    resume: bool = False,
    overwrite: bool = False,
    git_commit: str | None = None,
) -> None:
    """Solve the chosen grid or reuse a verified prefix of the same run.

    Use one writer per trusted output directory. The journal is authoritative.
    Both corpus formats and the per-cell summary are rebuilt on resume.
    """
    grid = SMOKE_GRID if smoke else DEFAULT_GRID
    manifest = _manifest(grid, smoke, git_commit)
    prepare(out, manifest, resume=resume, overwrite=overwrite)
    solver = SCPRSolver()
    results = out / "results.jsonl"
    mode: Literal["r+b", "x+b"] = "r+b" if resume and results.exists() else "x+b"
    with (
        results.open(mode) as journal,
        staged(out / "corpus.jsonl") as corpus,
        staged(out / "corpus.txt") as archive,
        staged(out / "summary.csv") as summary,
    ):
        writer = csv.writer(summary, lineterminator="\n")
        writer.writerow(
            [
                "cell_id",
                *(field.name for field in fields(Cell)),
                "count",
                *(key + "_count" for key in _COUNTS),
                "certified_rate",
            ]
        )
        for i, cell in enumerate(grid):
            cell_id = f"C{i:04d}"
            counts = dict.fromkeys(_COUNTS, 0)
            for sample in generate_cell(cell):
                corpus.write(dumps_json(sample) + "\n")
                archive.write(dumps_text(sample))
                row = _result(journal, solver, cell_id, sample)
                for key in counts:
                    counts[key] += int(row[key] is True)
            coordinates = {**asdict(cell), "density": f"{cell.density:.6f}"}
            writer.writerow(
                [
                    cell_id,
                    *coordinates.values(),
                    cell.instances,
                    *counts.values(),
                    f"{counts['certified'] / cell.instances:.9f}",
                ]
            )
        if read_result(journal) is not None:
            raise ValueError("Unexpected extra results after last instance")
    print(f"Wrote {manifest['instances']} instances across {len(grid)} cells.")


def main(argv: Sequence[str] | None = None) -> None:
    """Run the local benchmark CLI."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--out", required=True, type=Path, help="Local output directory"
    )
    parser.add_argument("--smoke", action="store_true", help="Run the six-case check")
    parser.add_argument(
        "--git-commit", help="Full source revision for installed wheels"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--resume", action="store_true", help="Reuse completed rows")
    group.add_argument("--overwrite", action="store_true", help="Replace managed files")
    args = parser.parse_args(argv)
    try:
        run(**vars(args))
    except ValueError as exc:
        parser.error(str(exc))
    except OSError as exc:
        parser.error(f"Run file access failed (errno {exc.errno})")


if __name__ == "__main__":
    main()
