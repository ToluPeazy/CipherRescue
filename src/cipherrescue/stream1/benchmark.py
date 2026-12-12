"""Verify Stream 1 SCPR solutions and record a resumable local run.

Use python -m cipherrescue.stream1.benchmark --smoke --out stream1-output.
Use --full instead of --smoke for the research grid. See docs/stream1/DESIGN.md.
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
from ..scpr.lp_solver import MIP_OPTIONS
from ..scpr.types import Reason, SCPRSolution
from ._run_files import append_result, prepare, read_result, staged
from .grid import DEFAULT_GRID, SMOKE_GRID
from .parametric import GENERATOR_VERSION, Cell, Sample, generate_cell
from .serialization import canonical_json, dumps_json, dumps_text

_TOL = 1e-9
# Stored numbers have nine decimal places, so each can move by up to 5e-10.
_SLACK = 2e-9
_MAX_INT = 2**53
_EXACT_PHASES = ("reduction", "ilp")
_PHASES = (*_EXACT_PHASES, "ilp_approx", "greedy")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_COUNTS = ("c1", "c2_review", "c3", "certified")
# Run manifest and results format. The corpus record format is separate:
# serialization.SCHEMA_VERSION stays 1 because the corpus bytes are unchanged.
MANIFEST_SCHEMA_VERSION = 2
_NUMBERS = ("delta", "objective", "lp_lower_bound", "planted_cost", "wall_seconds")
_NULLABLE = ("delta", "objective", "lp_lower_bound")
_ROW_KEYS = {
    "cell_id",
    "instance_id",
    "index",
    "derived_seed",
    "c3_classification",
    "phase",
    "selected",
    "planted_overlap",
    *_COUNTS,
    *_NUMBERS,
}
_CHEAPER = "cheaper_alternative"
_EQUAL = "equal_cost_alternative"
_ERROR = "solver or engine error"
_LABELS = {_CHEAPER: "c3_cheaper", _EQUAL: "c3_equal_cost", _ERROR: "c3_error"}
# Results store objectives to nine places, which moves them by at most 5e-10,
# so resume can only bound what evaluate saw. A stored objective within
# _CLEARLY_EQUAL of the recomputed cost matched it within _TOL before
# rounding. One further than _ROUNDED_TOL did not.
_CLEARLY_EQUAL = _TOL - 6e-10
_ROUNDED_TOL = _TOL + 5e-10


def evaluate(
    solution: SCPRSolution, ground_truth: frozenset[Reason]
) -> dict[str, object]:
    """Check activated pairs, signed candidate-minus-LP gap and planted set.

    An exact phase can certify the integer optimum with a positive gap.
    An approximate phase never certifies it, even with a tight bound.
    A feasible plant witnesses an error if the claimed optimum costs more.
    A valid alternative is cheaper only if the cover's own cost, which resume
    recomputes exactly, falls below the plant's by more than the tolerance.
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
        classification = _ERROR
        if valid:
            cheaper = cost < planted_cost - _TOL
            classification = _CHEAPER if cheaper else _EQUAL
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
        "planted_overlap": len(selected & ground_truth),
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
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generator_version": GENERATOR_VERSION,
        "package_version": __version__,
        "git_commit": revision or git_commit,
        "python_version": sys.version.split()[0],
        "scipy_version": scipy.__version__,
        "highs_version": _highs_version(),
        "solver_options": dict(MIP_OPTIONS),
        "platform": sys.platform,
        "grid_hash": hashlib.sha256(cells.encode()).hexdigest(),
        "smoke": smoke,
        "cells": len(grid),
        "instances": sum(cell.instances for cell in grid),
    }


def _number(value: object) -> float:
    """Read a JSON number that a float represents exactly, or reject the row."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or (isinstance(value, int) and abs(value) > _MAX_INT)
        or not math.isfinite(value)
    ):
        raise ValueError("Result row has a field of the wrong type")
    return float(value)


def _check_saved(row: dict[str, object], sample: Sample) -> None:
    """Reject a checksummed row that its regenerated instance contradicts.

    The unkeyed row hash detects damage, not edits. Recompute the set logic
    exactly and compare stored numbers within a slack for their rounding.
    Require only those implications of evaluate that the slack cannot reverse.
    """
    if row.keys() != _ROW_KEYS:
        raise ValueError("Result row has missing or unexpected fields")
    planted = _number(row["planted_cost"])
    _number(row["wall_seconds"])
    objective, bound, delta = (
        None if row[key] is None else _number(row[key])
        for key in ("objective", "lp_lower_bound", "delta")
    )
    selected = row["selected"]
    classification = row["c3_classification"]
    if not (
        all(isinstance(row[key], bool) for key in _COUNTS)
        and all(
            type(row[key]) is int
            for key in ("index", "derived_seed", "planted_overlap")
        )
        and row["phase"] in _PHASES
        and classification in (None, *_LABELS)
        and isinstance(selected, list)
        and all(isinstance(name, str) for name in selected)
        and selected == sorted(set(selected))
    ):
        raise ValueError("Result row has a field of the wrong type")
    instance = sample.instance
    names = set(selected)
    if not names <= {reason.name for reason in instance.reasons}:
        raise ValueError("Result row selects a reason outside its instance")
    covered = {
        signal
        for pair in instance.covering_pairs
        if {reason.name for reason in pair.reason_set} <= names
        for signal in pair.covering_set
    }
    c1 = instance.universe <= covered
    truth = {reason.name for reason in sample.ground_truth}
    c3 = names == truth
    expected = math.fsum(instance.costs[r] for r in sample.ground_truth)
    cost = math.fsum(instance.costs[r] for r in instance.reasons if r.name in names)
    if (
        row["c1"] is not c1
        or row["c3"] is not c3
        or (classification is None) is not c3
        or row["planted_overlap"] != len(names & truth)
        or (
            classification in (_CHEAPER, _EQUAL)
            and (
                not c1
                or objective is None
                or cost > expected + _TOL
                or abs(objective - cost) > _ROUNDED_TOL
            )
        )
        or (
            classification in (_CHEAPER, _EQUAL)
            and (classification == _CHEAPER) is not (cost < expected - _TOL)
        )
        or (
            classification == _ERROR
            and c1
            and cost <= expected + _TOL
            and objective is not None
            and abs(objective - cost) <= _CLEARLY_EQUAL
        )
        or abs(planted - expected) > _TOL
        or (objective is not None and abs(objective - cost) > _SLACK)
    ):
        raise ValueError("Result row contradicts its regenerated instance")
    if row["certified"] and row["phase"] not in _EXACT_PHASES:
        raise ValueError("Invalid certification of a non-exact solver phase")
    if row["certified"] and not (c1 and classification != _ERROR):
        raise ValueError("Invalid certification of a non-covering or wrong answer")
    if (
        row["certified"]
        and objective is not None
        and (cost > expected + _TOL or abs(objective - cost) > _ROUNDED_TOL)
    ):
        raise ValueError("Invalid certification of an answer evaluate rejects")
    if row["certified"] and any(row[key] is None for key in _NULLABLE):
        raise ValueError("Invalid certification without a finite cost and bound")
    if objective is None or bound is None:
        consistent = delta is None
    else:
        consistent = delta is not None and abs(delta - (objective - bound)) <= _SLACK
    if not consistent:
        raise ValueError("Result row gap is not its objective minus its bound")
    if (
        row["certified"]
        and objective is not None
        and bound is not None
        and delta is not None
        and (bound < -_SLACK or delta < -_SLACK or objective > planted + _SLACK)
    ):
        raise ValueError("Invalid certification of a negative gap or a costlier answer")
    if not row["certified"] and not row["c2_review"]:
        raise ValueError("Uncertified result row is not flagged for review")
    if not row["c2_review"] and (
        (delta is not None and delta > _SLACK) or (bound is not None and bound <= 0)
    ):
        raise ValueError("Result row with a gap or no positive bound lacks review")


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
        _check_saved(saved, sample)
        return saved
    start = perf_counter()
    solution = solver.solve(sample.instance)
    elapsed = perf_counter() - start
    # Resume refuses a phase outside _PHASES, so never journal one.
    if solution.solver_phase not in _PHASES:
        raise ValueError("Unknown solver phase in result")
    row = {
        **identity,
        **evaluate(solution, sample.ground_truth),
        "wall_seconds": elapsed,
    }
    # JSON has no non-finite numbers. Evaluate never certifies such a row.
    for key in _NULLABLE:
        value = row[key]
        if isinstance(value, float) and not math.isfinite(value):
            row[key] = None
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
                *(f"phase_{phase}_count" for phase in _PHASES),
                *(name + "_count" for name in _LABELS.values()),
            ]
        )
        for i, cell in enumerate(grid):
            cell_id = f"C{i:04d}"
            counts = dict.fromkeys(_COUNTS, 0)
            phases = dict.fromkeys(_PHASES, 0)
            labels = dict.fromkeys(_LABELS, 0)
            for sample in generate_cell(cell):
                corpus.write(dumps_json(sample) + "\n")
                archive.write(dumps_text(sample))
                row = _result(journal, solver, cell_id, sample)
                for key in counts:
                    counts[key] += int(row[key] is True)
                phases[str(row["phase"])] += 1
                if row["c3_classification"] is not None:
                    labels[str(row["c3_classification"])] += 1
            coordinates = {**asdict(cell), "density": f"{cell.density:.6f}"}
            writer.writerow(
                [
                    cell_id,
                    *coordinates.values(),
                    cell.instances,
                    *counts.values(),
                    f"{counts['certified'] / cell.instances:.9f}",
                    *phases.values(),
                    *labels.values(),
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
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--smoke", action="store_true", help="Run the six-case check")
    choice.add_argument(
        "--full",
        action="store_true",
        help=f"Run the research grid ({sum(c.instances for c in DEFAULT_GRID)} "
        "instances)",
    )
    parser.add_argument(
        "--git-commit", help="Full source revision for installed wheels"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--resume", action="store_true", help="Reuse completed rows")
    group.add_argument("--overwrite", action="store_true", help="Replace managed files")
    args = parser.parse_args(argv)
    try:
        run(
            args.out,
            smoke=args.smoke,
            resume=args.resume,
            overwrite=args.overwrite,
            git_commit=args.git_commit,
        )
    except ValueError as exc:
        parser.error(str(exc))
    except OSError as exc:
        parser.error(f"Run file access failed (errno {exc.errno})")


if __name__ == "__main__":
    main()
