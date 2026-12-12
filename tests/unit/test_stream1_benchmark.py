"""Independent diagnostic checks and recovery tests for the Stream 1 CLI."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import platform
import re
import stat
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
import scipy

from cipherrescue import __version__
from cipherrescue.scpr import lp_solver
from cipherrescue.scpr.engine import SCPRSolver
from cipherrescue.scpr.types import (
    CoveringPair,
    Reason,
    SCPRInstance,
    SCPRSolution,
    Signal,
)
from cipherrescue.stream1 import _run_files, benchmark
from cipherrescue.stream1.grid import SMOKE_GRID
from cipherrescue.stream1.parametric import (
    GENERATOR_VERSION,
    Cell,
    Sample,
    generate_cell,
)
from cipherrescue.stream1.serialization import canonical_json, loads_json, loads_text

_A, _B, _C = Reason("A"), Reason("B"), Reason("C")
_TRUTH = frozenset({_A, _B})
_CHEAPER = "cheaper_alternative"
_EQUAL = "equal_cost_alternative"
_ERROR = "solver or engine error"


def _answer(
    selected: frozenset[Reason] = _TRUTH,
    *,
    alternative_cost: float = 2.0,
    phase: str = "ilp",
) -> SCPRSolution:
    """Two signals, with either A AND B or C needed to explain the second."""
    first, second = Signal("first"), Signal("second")
    universe = frozenset({first, second})
    instance = SCPRInstance(
        universe,
        frozenset({_A, _B, _C}),
        [
            CoveringPair(frozenset({first}), frozenset({_A})),
            CoveringPair(frozenset({second}), _TRUTH),
            CoveringPair(universe, frozenset({_C})),
        ],
        {_A: 1.0, _B: 1.0, _C: alternative_cost},
    )
    return SCPRSolution(
        instance,
        selected,
        sum(instance.costs[r] for r in selected),
        min(2.0, alternative_cost),
        {},
        frozenset(),
        phase,
    )


def test_c1_requires_every_reason_even_if_engine_reports_no_missing_signals() -> None:
    checks = benchmark.evaluate(_answer(frozenset({_A})), _TRUTH)
    assert checks["c1"] is False
    assert checks["certified"] is False
    assert checks["c3"] is False
    assert checks["c3_classification"] == _ERROR


@pytest.mark.parametrize("phase", ["ilp", "reduction", "ilp_approx", "greedy"])
def test_exact_cover_with_tight_bound_still_requires_exact_phase(phase: str) -> None:
    checks = benchmark.evaluate(_answer(phase=phase), _TRUTH)
    assert checks["c1"] is True
    assert checks["delta"] == 0.0
    assert checks["phase"] == phase
    assert checks["certified"] is (phase in {"ilp", "reduction"})
    assert checks["c2_review"] is (phase in {"ilp_approx", "greedy"})
    assert checks["c3"] is True
    assert checks["c3_classification"] is None
    assert checks["selected"] == ["A", "B"]


def test_c2_positive_gap_on_triangle_does_not_invalidate_integer_optimum() -> None:
    # Every two columns cover the triangle. Half of each covers it fractionally.
    x, y, z = Signal("x"), Signal("y"), Signal("z")
    triangle = SCPRInstance(
        frozenset({x, y, z}),
        frozenset({_A, _B, _C}),
        [
            CoveringPair(frozenset({x, y}), frozenset({_A})),
            CoveringPair(frozenset({y, z}), frozenset({_B})),
            CoveringPair(frozenset({x, z}), frozenset({_C})),
        ],
    )
    solution = SCPRSolution(triangle, _TRUTH, 2.0, 1.5, {}, frozenset(), "ilp")
    checks = benchmark.evaluate(solution, _TRUTH)
    assert checks["delta"] == 0.5
    assert checks["certified"] is True
    assert checks["c2_review"] is True


@pytest.mark.parametrize(
    ("bound", "certified", "review"),
    [
        (2.0 + 5e-10, True, False),
        (2.1, False, True),
        (0.0, True, True),
        (-1.0, False, True),
    ],
)
def test_c2_bound_anomalies_and_roundoff(
    bound: float, certified: bool, review: bool
) -> None:
    checks = benchmark.evaluate(replace(_answer(), lp_lower_bound=bound), _TRUTH)
    assert checks["delta"] == pytest.approx(2.0 - bound, abs=1e-9)
    assert checks["certified"] is certified
    assert checks["c2_review"] is review


@pytest.mark.parametrize(("cost", "label"), [(1.99, _CHEAPER), (2.0, _EQUAL)])
def test_c3_valid_cheaper_or_equal_explanation(cost: float, label: str) -> None:
    solution = _answer(frozenset({_C}), alternative_cost=cost)
    checks = benchmark.evaluate(solution, _TRUTH)
    assert checks["c1"] is True
    assert checks["c3"] is False
    assert checks["c3_classification"] == label
    assert checks["planted_overlap"] == 0
    assert checks["certified"] is True
    assert checks["planted_cost"] == 2.0
    assert checks["objective"] == cost


@pytest.mark.parametrize("selected", [frozenset({_C}), _TRUTH | {_C}])
def test_c3_rejects_costlier_and_spurious_answers(selected: frozenset[Reason]) -> None:
    solution = _answer(selected, alternative_cost=3.0)
    checks = benchmark.evaluate(solution, _TRUTH)
    assert checks["c1"] is True
    assert checks["c3"] is False
    assert checks["c3_classification"] == _ERROR
    assert checks["certified"] is False


def test_inconsistent_reported_cost_cannot_hide_a_costlier_explanation() -> None:
    solution = _answer(frozenset({_C}), alternative_cost=3.0)
    checks = benchmark.evaluate(replace(solution, objective_value=2.0), _TRUTH)
    assert checks["c3_classification"] == _ERROR
    assert checks["certified"] is False


@pytest.fixture
def solves(monkeypatch: pytest.MonkeyPatch) -> list[SCPRInstance]:
    """Return the plant at zero gap, alternating exact and fallback phases."""
    samples = [sample for cell in SMOKE_GRID for sample in generate_cell(cell)]
    calls: list[SCPRInstance] = []

    def solve(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        calls.append(instance)
        sample = next(s for s in samples if s.instance == instance)
        phase = ("ilp", "greedy", "reduction", "ilp_approx")[samples.index(sample) % 4]
        truth = sample.ground_truth
        cost = sum(instance.costs[r] for r in truth)
        return SCPRSolution(instance, truth, cost, cost, {}, frozenset(), phase)

    monkeypatch.setattr(SCPRSolver, "solve", solve)
    return calls


def _rows(out: Path) -> list[dict[str, object]]:
    data = (out / "results.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in data.splitlines()]


def test_cli_manifest_archives_and_certified_denominator(
    tmp_path: Path, solves: list[SCPRInstance], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "run"
    benchmark.main(["--out", str(out), "--smoke"])
    assert "Wrote 6 instances across 3 cells." in capsys.readouterr().out
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest) == {
        "schema_version",
        "generator_version",
        "package_version",
        "git_commit",
        "python_version",
        "scipy_version",
        "highs_version",
        "solver_options",
        "platform",
        "grid_hash",
        "smoke",
        "cells",
        "instances",
    }
    assert manifest["schema_version"] == 2
    assert manifest["generator_version"] == GENERATOR_VERSION
    assert manifest["package_version"] == __version__
    assert manifest["python_version"] == platform.python_version()
    assert manifest["scipy_version"] == scipy.__version__
    assert manifest["highs_version"] is None or re.fullmatch(
        r"\d+\.\d+\.\d+", manifest["highs_version"]
    )
    assert manifest["solver_options"] == {"mip_rel_gap": 0.0}
    assert manifest["platform"]
    assert manifest["git_commit"] is None or re.fullmatch(
        r"[0-9a-f]{40}(?:[0-9a-f]{24})?", manifest["git_commit"]
    )
    assert re.fullmatch(r"[0-9a-f]{64}", manifest["grid_hash"])
    assert manifest["smoke"] is True
    assert manifest["cells"] == 3
    assert manifest["instances"] == len(solves) == 6

    corpus = (out / "corpus.jsonl").read_bytes()
    archive = (out / "corpus.txt").read_bytes()
    assert b"\r" not in corpus + archive
    assert corpus.endswith(b"\n") and archive.endswith(b"END\n")
    samples = [loads_json(line) for line in corpus.decode().splitlines()]
    records = archive.decode().split("END\n")
    assert [loads_text(block + "END\n") for block in records[:-1]] == samples
    assert [sample.instance for sample in samples] == solves

    rows = _rows(out)
    assert len({row["instance_id"] for row in rows}) == len(rows) == 6
    for row, sample in zip(rows, samples, strict=True):
        assert row["derived_seed"] == sample.derived_seed
        assert row["index"] == sample.index
        assert isinstance(row["wall_seconds"], (int, float))
        assert row["wall_seconds"] >= 0
        assert row["certified"] is (row["phase"] in {"ilp", "reduction"})
        assert row["delta"] == 0.0
        assert row["c1"] is row["c3"] is True
    with (out / "summary.csv").open(encoding="utf-8", newline="") as stream:
        groups = list(csv.DictReader(stream))
    assert len(groups) == len({row["cell_id"] for row in rows}) == 3
    for group in groups:
        members = [row for row in rows if row["cell_id"] == group["cell_id"]]
        assert len(members) == int(group["count"]) == 2
        assert int(group["certified_count"]) == 1
        assert float(group["certified_rate"]) == 0.5
        assert int(group["c1_count"]) == int(group["c3_count"]) == 2
        assert int(group["c2_review_count"]) == 1


def test_interruption_and_torn_tail_resume_without_repeating_work(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    solve = SCPRSolver.solve

    def interrupt(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        if len(solves) == 2:
            raise KeyboardInterrupt
        return solve(self, instance)

    with monkeypatch.context() as patch:
        patch.setattr(SCPRSolver, "solve", interrupt)
        with pytest.raises(KeyboardInterrupt):
            benchmark.run(tmp_path, smoke=True)

    first = _rows(tmp_path)
    assert len(first) == 2
    path = tmp_path / "results.jsonl"
    with path.open("ab") as stream:
        stream.write(b'{"partial":')
    benchmark.run(tmp_path, smoke=True, resume=True)
    rows = _rows(tmp_path)
    assert rows[:2] == first
    assert len({r["instance_id"] for r in rows}) == len(solves) == 6
    assert len(rows) == 6
    completed = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(solves) == 6
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == completed


@pytest.mark.parametrize("resume", [True, False], ids=["resume", "overwrite"])
def test_restart_after_a_hard_kill_removes_its_staged_files(
    tmp_path: Path,
    solves: list[SCPRInstance],
    monkeypatch: pytest.MonkeyPatch,
    resume: bool,
) -> None:
    solve = SCPRSolver.solve

    def interrupt(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        if len(solves) == 2:
            raise KeyboardInterrupt
        return solve(self, instance)

    # SIGKILL runs no cleanup, so emulate it by disabling every unlink.
    with monkeypatch.context() as patch:
        patch.setattr(SCPRSolver, "solve", interrupt)
        patch.setattr(Path, "unlink", lambda self, missing_ok=False: None)
        with pytest.raises(KeyboardInterrupt):
            benchmark.run(tmp_path, smoke=True)
    assert len(_rows(tmp_path)) == 2
    assert len(list(tmp_path.iterdir())) == 6
    benchmark.run(tmp_path, smoke=True, resume=resume, overwrite=not resume)
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        ".gitignore",
        "corpus.jsonl",
        "corpus.txt",
        "manifest.json",
        "results.jsonl",
        "summary.csv",
    ]
    assert len(_rows(tmp_path)) == 6


@pytest.mark.parametrize("damage", ["intact", "missing", "edited"])
@pytest.mark.parametrize("resume", [True, False], ids=["resume", "overwrite"])
def test_run_folder_ignores_itself_and_restarts_restore_the_rule(
    tmp_path: Path, solves: list[SCPRInstance], damage: str, resume: bool
) -> None:
    benchmark.run(tmp_path, smoke=True)
    ignore = tmp_path / ".gitignore"
    assert ignore.read_bytes() == b"*\n"
    if damage == "missing":
        ignore.unlink()
    elif damage == "edited":
        ignore.write_bytes(b"!summary.csv\n")
    rows = _rows(tmp_path)
    benchmark.run(tmp_path, smoke=True, resume=resume, overwrite=not resume)
    assert ignore.read_bytes() == b"*\n"
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        ".gitignore",
        "corpus.jsonl",
        "corpus.txt",
        "manifest.json",
        "results.jsonl",
        "summary.csv",
    ]
    assert len(solves) == (6 if resume else 12)
    if resume:
        assert _rows(tmp_path) == rows


# NamedTemporaryFile inserts eight characters from [a-z0-9_] on CPython 3.11-3.13.
@pytest.mark.parametrize(
    "name",
    [
        "summary.csv-my_backup_copy",
        "summary.csv-abc_123",
        "corpus.txt-ABCDEFGH",
        "corpus.txt-\u00f1and\u00fa123",
        "results.jsonl-\u6570\u636e\u6570\u636e\u6570\u636e\u6570\u636e",
        "manifest.json-\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668",
    ],
    ids=["long", "short", "upper-case", "accented", "cjk", "arabic-digits"],
)
@pytest.mark.parametrize("resume", [True, False], ids=["resume", "overwrite"])
def test_restart_keeps_files_that_no_staged_write_could_name(
    tmp_path: Path, solves: list[SCPRInstance], name: str, resume: bool
) -> None:
    benchmark.run(tmp_path, smoke=True)
    kept = tmp_path / f".stream1-{name}.partial"
    try:
        kept.write_bytes(b"keep")
    except (OSError, UnicodeError):
        pytest.skip("The file system cannot store this name")
    leftover = tmp_path / ".stream1-summary.csv-abcd_123.partial"
    leftover.write_bytes(b"stale")
    benchmark.run(tmp_path, smoke=True, resume=resume, overwrite=not resume)
    assert kept.read_bytes() == b"keep"
    assert not leftover.exists()


def test_restart_refuses_a_link_named_like_a_staged_file(
    tmp_path: Path, solves: list[SCPRInstance]
) -> None:
    out = tmp_path / "run"
    benchmark.run(out, smoke=True)
    outside = tmp_path / "outside"
    outside.write_bytes(b"unchanged")
    link = out / ".stream1-corpus.txt-abcd1234.partial"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Symbolic links are unavailable")
    for resume in (True, False):
        with pytest.raises(ValueError, match="Unsafe output path"):
            benchmark.run(out, smoke=True, resume=resume, overwrite=not resume)
    assert link.is_symlink()
    assert outside.read_bytes() == b"unchanged"
    assert len(solves) == 6


def test_run_writes_the_published_corpus_under_manifest_schema_2(
    tmp_path: Path, solves: list[SCPRInstance]
) -> None:
    benchmark.run(tmp_path, smoke=True)
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 2
    digests = [
        hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        for name in ("corpus.jsonl", "corpus.txt")
    ]
    assert digests == [
        "6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da",
        "46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030",
    ]


def test_resume_refuses_a_version_1_run_folder(
    tmp_path: Path, solves: list[SCPRInstance]
) -> None:
    benchmark.run(tmp_path, smoke=True)
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    manifest.pop("solver_options")
    old = (canonical_json({**manifest, "schema_version": 1}) + "\n").encode()
    (tmp_path / "manifest.json").write_bytes(old)
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    with pytest.raises(ValueError, match="manifest schema 1.*fresh run folder"):
        benchmark.run(tmp_path, smoke=True, resume=True)
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before
    assert len(solves) == 6


def test_resume_refuses_a_run_made_with_other_solver_options(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    benchmark.run(tmp_path, smoke=True)
    monkeypatch.setitem(lp_solver.MIP_OPTIONS, "mip_rel_gap", 1e-4)
    with pytest.raises(ValueError, match="identical run manifest"):
        benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(solves) == 6


@pytest.mark.parametrize(
    "damage", ["manifest", "duplicate", "malformed", "checksum", "extra", "oversized"]
)
def test_reject_incompatible_or_corrupt_checkpoint(
    tmp_path: Path, solves: list[SCPRInstance], damage: str
) -> None:
    benchmark.run(tmp_path, smoke=True)
    path = tmp_path / "results.jsonl"
    if damage == "manifest":
        path = tmp_path / "manifest.json"
        data = path.read_bytes()
        digest = json.loads(data)["grid_hash"].encode()
        path.write_bytes(data.replace(digest, b"0" * 64))
    elif damage == "duplicate":
        path.write_bytes(path.read_bytes().splitlines(keepends=True)[0] * 2)
    elif damage == "extra":
        path.write_bytes(path.read_bytes() * 2)
    elif damage == "checksum":
        data = path.read_bytes()
        path.write_bytes(data.replace(b'"ilp"', b'"greedy"', 1))
    elif damage == "oversized":
        path.write_bytes(b"x" * 16_385)
    else:
        path.write_bytes(b"{malformed}\n")
    before = path.read_bytes()
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, smoke=True, resume=True)
    assert path.read_bytes() == before
    assert len(solves) == 6


@pytest.mark.parametrize(
    ("phase", "message"),
    [
        ("greedy", "certification"),
        ("ilp_approx", "certification"),
        ("unknown", "wrong type"),
    ],
)
def test_resume_cannot_certify_a_fallback_even_with_a_valid_checksum(
    tmp_path: Path, solves: list[SCPRInstance], phase: str, message: str
) -> None:
    benchmark.run(tmp_path, smoke=True)
    first = _rows(tmp_path)[0]
    first.pop("row_hash")
    assert first["certified"] is True
    first["phase"] = phase
    first["row_hash"] = hashlib.sha256(canonical_json(first).encode()).hexdigest()
    (tmp_path / "results.jsonl").write_bytes((canonical_json(first) + "\n").encode())
    with pytest.raises(ValueError, match=message):
        benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(solves) == 6


def _certify_a_costlier_superset(row: dict[str, Any]) -> None:
    """Relabel the plant plus one spare reason as a certified alternative."""
    costs = {
        r.name: c for r, c in next(generate_cell(SMOKE_GRID[0])).instance.costs.items()
    }
    row["selected"] = sorted([*row["selected"], min(set(costs) - set(row["selected"]))])
    row["objective"] = math.fsum(costs[name] for name in row["selected"])
    row["delta"] = row["objective"] - row["lp_lower_bound"]
    row.update(c3=False, c3_classification=_EQUAL, c2_review=True)


def _offer_a_costlier_superset(row: dict[str, Any]) -> None:
    """Keep that costlier superset as an uncertified alternative explanation."""
    _certify_a_costlier_superset(row)
    row["certified"] = False


def _rewrite_first_row(out: Path, edit: Callable[[dict[str, Any]], object]) -> bytes:
    """Edit the first journal row and recompute its unkeyed checksum."""
    path = out / "results.jsonl"
    first, *rest = path.read_bytes().splitlines(keepends=True)
    row = json.loads(first)
    row.pop("row_hash")
    edit(row)
    row["row_hash"] = hashlib.sha256(canonical_json(row).encode()).hexdigest()
    data = (canonical_json(row) + "\n").encode() + b"".join(rest)
    path.write_bytes(data)
    return data


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        pytest.param(lambda row: row.pop("c1"), "fields", id="missing-key"),
        pytest.param(lambda row: row.update(note=1), "fields", id="extra-key"),
        pytest.param(lambda row: row.update(index=False), "type", id="bool-index"),
        pytest.param(lambda row: row.update(c3=1), "type", id="integer-flag"),
        pytest.param(lambda row: row.update(objective="2"), "type", id="text-cost"),
        pytest.param(lambda row: row["selected"].reverse(), "type", id="unsorted"),
        pytest.param(
            lambda row: row["selected"].append(row["selected"][-1]),
            "type",
            id="repeated",
        ),
        pytest.param(
            lambda row: row["selected"].append("F99"), "outside", id="foreign-reason"
        ),
        pytest.param(
            lambda row: row.update(c1=False, c3=False),
            "regenerated",
            id="certified-without-c1",
        ),
        pytest.param(lambda row: row.update(c3=False), "regenerated", id="c3-flag"),
        pytest.param(
            lambda row: row.update(planted_overlap=row["planted_overlap"] - 1),
            "regenerated",
            id="overlap-count",
        ),
        pytest.param(
            lambda row: row.update(planted_overlap=True), "type", id="bool-overlap"
        ),
        pytest.param(lambda row: row.update(phase="exact"), "type", id="phase-name"),
        pytest.param(
            lambda row: row.update(c3_classification=_CHEAPER),
            "regenerated",
            id="classified-match",
        ),
        pytest.param(
            lambda row: row.update(planted_cost=row["planted_cost"] + 1e-6),
            "regenerated",
            id="planted-cost",
        ),
        pytest.param(
            lambda row: row.update(
                selected=[],
                objective=0.0,
                delta=-row["lp_lower_bound"],
                c1=False,
                c3=False,
                c3_classification=_CHEAPER,
                certified=False,
                c2_review=True,
                planted_overlap=0,
            ),
            "regenerated",
            id="alternative-non-cover",
        ),
        pytest.param(
            lambda row: row.update(
                selected=[],
                objective=0.0,
                delta=-row["lp_lower_bound"],
                c1=False,
                c3=False,
                c3_classification=_ERROR,
                planted_overlap=0,
            ),
            "certification",
            id="certified-non-cover",
        ),
        pytest.param(lambda row: row.update(certified=False), "review", id="unflagged"),
        pytest.param(
            lambda row: row.update(planted_cost=None), "type", id="null-plant"
        ),
        pytest.param(
            lambda row: row.update(lp_lower_bound=None),
            "certification",
            id="certified-null-bound",
        ),
        pytest.param(
            lambda row: row.update(planted_cost=10**400), "type", id="overflowing-int"
        ),
        pytest.param(
            lambda row: row.update(wall_seconds=2**53 + 1), "type", id="inexact-int"
        ),
        pytest.param(
            lambda row: row.update(objective=99.0, delta=99.0 - row["lp_lower_bound"]),
            "regenerated",
            id="objective-not-cost",
        ),
        pytest.param(
            lambda row: row.update(delta=-7.0), "minus", id="gap-not-difference"
        ),
        pytest.param(
            lambda row: row.update(delta=None, certified=False, c2_review=True),
            "minus",
            id="null-gap",
        ),
        pytest.param(
            lambda row: row.update(lp_lower_bound=-5.0, delta=row["objective"] + 5.0),
            "certification",
            id="negative-bound",
        ),
        pytest.param(
            _certify_a_costlier_superset, "regenerated", id="costlier-than-plant"
        ),
        pytest.param(
            _offer_a_costlier_superset, "regenerated", id="costlier-alternative"
        ),
        pytest.param(
            lambda row: row.update(lp_lower_bound=row["objective"] - 1.0, delta=1.0),
            "review",
            id="unflagged-gap",
        ),
    ],
)
def test_resume_rejects_a_checksummed_row_its_instance_contradicts(
    tmp_path: Path,
    solves: list[SCPRInstance],
    edit: Callable[[dict[str, Any]], object],
    message: str,
) -> None:
    benchmark.run(tmp_path, smoke=True)
    before = _rewrite_first_row(tmp_path, edit)
    with pytest.raises(ValueError, match=message):
        benchmark.run(tmp_path, smoke=True, resume=True)
    assert (tmp_path / "results.jsonl").read_bytes() == before
    assert len(solves) == 6


@pytest.mark.parametrize(
    ("label", "finite", "overlap", "accepted"),
    [
        pytest.param(_CHEAPER, True, 0, True, id="cheaper"),
        pytest.param(_EQUAL, True, 0, False, id="cheaper-called-equal"),
        pytest.param(_CHEAPER, False, 0, False, id="cheaper-without-cost"),
        pytest.param(_ERROR, True, 0, False, id="valid-called-error"),
        pytest.param(_ERROR, False, 0, True, id="error-without-cost"),
        pytest.param(_CHEAPER, True, 1, False, id="overlap-off-by-one"),
    ],
)
def test_saved_alternative_label_is_recomputed(
    label: str, finite: bool, overlap: int, accepted: bool
) -> None:
    """Resume rederives the label from costs it can recompute exactly."""
    sample = next(generate_cell(SMOKE_GRID[0]))
    spare = min(
        set(sample.instance.reasons) - sample.ground_truth, key=lambda r: r.name
    )
    # The plant becomes a strictly cheaper cover of a costlier planted set.
    costlier = replace(sample, ground_truth=sample.ground_truth | {spare})
    cost = math.fsum(sample.instance.costs[r] for r in sample.ground_truth)
    row: dict[str, object] = {
        "cell_id": "C0000",
        "instance_id": "C0000-0000",
        "index": 0,
        "derived_seed": sample.derived_seed,
        "phase": "ilp",
        "selected": sorted(r.name for r in sample.ground_truth),
        "objective": cost if finite else None,
        "lp_lower_bound": None,
        "delta": None,
        "planted_cost": math.fsum(
            sample.instance.costs[r] for r in costlier.ground_truth
        ),
        "planted_overlap": len(sample.ground_truth) + overlap,
        "wall_seconds": 0.0,
        "c1": True,
        "c2_review": True,
        "certified": False,
        "c3": False,
        "c3_classification": label,
    }
    if accepted:
        benchmark._check_saved(row, costlier)
    else:
        with pytest.raises(ValueError, match="regenerated"):
            benchmark._check_saved(row, costlier)


@pytest.mark.parametrize(
    ("certify", "offset", "accepted"),
    [
        # Nine-place rounding moves a stored objective by at most 5e-10, so
        # 1.4e-9 may have been within 1e-9 of the cost when evaluated.
        pytest.param(False, 1.4e-9, True, id="alternative-within-rounding"),
        pytest.param(False, 1.6e-9, False, id="alternative-beyond-rounding"),
        pytest.param(True, 1.4e-9, True, id="certified-within-rounding"),
        pytest.param(True, 1.6e-9, False, id="certified-beyond-rounding"),
    ],
)
def test_saved_objective_must_match_cost_as_evaluate_requires(
    certify: bool, offset: float, accepted: bool
) -> None:
    """An alternative or certified row needs an objective evaluate accepted."""
    sample = next(generate_cell(SMOKE_GRID[0]))
    spare = min(
        set(sample.instance.reasons) - sample.ground_truth, key=lambda r: r.name
    )
    costlier = replace(sample, ground_truth=sample.ground_truth | {spare})
    truth = costlier if not certify else sample
    cost = math.fsum(sample.instance.costs[r] for r in sample.ground_truth)
    objective = cost + offset
    row: dict[str, object] = {
        "cell_id": "C0000",
        "instance_id": "C0000-0000",
        "index": 0,
        "derived_seed": sample.derived_seed,
        "phase": "ilp",
        "selected": sorted(r.name for r in sample.ground_truth),
        "objective": objective,
        "lp_lower_bound": objective if certify else None,
        "delta": 0.0 if certify else None,
        "planted_cost": math.fsum(sample.instance.costs[r] for r in truth.ground_truth),
        "planted_overlap": len(sample.ground_truth),
        "wall_seconds": 0.0,
        "c1": True,
        "c2_review": not certify,
        "certified": certify,
        "c3": certify,
        "c3_classification": None if certify else _CHEAPER,
    }
    if accepted:
        benchmark._check_saved(row, truth)
    else:
        with pytest.raises(ValueError, match="regenerated|evaluate rejects"):
            benchmark._check_saved(row, truth)


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(
            lambda row: row.update(phase="greedy", certified=False, c2_review=True),
            id="fallback",
        ),
        # A stored delta of 1e-9 may round a true gap on either side of the
        # review threshold, so neither flag value can be rejected.
        pytest.param(lambda row: row.update(delta=1e-9), id="tight-rounded-gap"),
        pytest.param(
            lambda row: row.update(delta=1e-9, c2_review=True), id="loose-rounded-gap"
        ),
        # Nine-place rounding moves each stored number by up to 5e-10.
        pytest.param(
            lambda row: row.update(objective=row["objective"] + 1e-9, delta=1e-9),
            id="rounded-cost",
        ),
        pytest.param(
            lambda row: row.update(
                lp_lower_bound=row["lp_lower_bound"] + 1.5e-9, delta=-1.5e-9
            ),
            id="rounded-bound",
        ),
    ],
)
def test_resume_keeps_consistent_rows_without_rederiving_thresholds(
    tmp_path: Path,
    solves: list[SCPRInstance],
    edit: Callable[[dict[str, Any]], object],
) -> None:
    benchmark.run(tmp_path, smoke=True)
    data = _rewrite_first_row(tmp_path, edit)
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert (tmp_path / "results.jsonl").read_bytes() == data
    assert len(solves) == 6


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("lp_lower_bound", math.nan),
        ("lp_lower_bound", -math.inf),
        ("objective_value", math.inf),
    ],
)
def test_non_finite_solver_value_is_recorded_for_review(
    tmp_path: Path,
    solves: list[SCPRInstance],
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    value: float,
) -> None:
    solve = SCPRSolver.solve

    def damaged(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        solution = solve(self, instance)
        setattr(solution, field, value)
        return solution

    monkeypatch.setattr(SCPRSolver, "solve", damaged)
    benchmark.run(tmp_path, smoke=True)
    rows = _rows(tmp_path)
    assert len(rows) == 6
    for row in rows:
        assert row["certified"] is False
        assert row["c2_review"] is True
        assert row["delta"] is None
        assert (row["lp_lower_bound"] is None) is (field == "lp_lower_bound")
        assert (row["objective"] is None) is (field == "objective_value")
    completed = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(solves) == 6
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == completed
    with (tmp_path / "summary.csv").open(encoding="utf-8", newline="") as stream:
        for group in csv.DictReader(stream):
            assert int(group["certified_count"]) == 0
            assert int(group["c2_review_count"]) == 2
            assert int(group["c1_count"]) == int(group["c3_count"]) == 2


def _padded(phase: str | None = None) -> Callable[..., SCPRSolution]:
    """Return each answer plus one spare reason at its true, higher cost."""
    solve = SCPRSolver.solve

    def padded(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        solution = solve(self, instance)
        spare = min(instance.reasons - solution.optimal_reasons, key=lambda r: r.name)
        chosen = solution.optimal_reasons | {spare}
        return replace(
            solution,
            optimal_reasons=chosen,
            objective_value=math.fsum(instance.costs[r] for r in chosen),
            solver_phase=phase or solution.solver_phase,
        )

    return padded


def test_summary_counts_phases_and_c3_classes(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(SCPRSolver, "solve", _padded())
    benchmark.run(tmp_path, smoke=True)
    with (tmp_path / "summary.csv").open(encoding="utf-8", newline="") as stream:
        groups = list(csv.DictReader(stream))
    assert len(groups) == 3
    totals = dict.fromkeys(benchmark._PHASES, 0)
    for group in groups:
        count = int(group["count"])
        for phase in totals:
            totals[phase] += int(group[f"phase_{phase}_count"])
        assert sum(int(group[f"phase_{p}_count"]) for p in totals) == count
        assert int(group["c3_error_count"]) == count
        assert int(group["c3_cheaper_count"]) == int(group["c3_equal_cost_count"]) == 0
        assert int(group["c3_count"]) == int(group["certified_count"]) == 0
        assert int(group["c2_review_count"]) == count
    # The fixture cycles ilp, greedy, reduction and ilp_approx over six samples.
    assert totals == {"reduction": 1, "ilp": 2, "ilp_approx": 1, "greedy": 2}
    for row in _rows(tmp_path):
        selected = row["selected"]
        assert isinstance(selected, list)
        assert row["planted_overlap"] == len(selected) - 1
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(solves) == 6


def test_summary_counts_each_c3_class_per_cell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each sample is replanted so one answer per class is exactly known.

    The plant becomes plant + {x}, and a second spare reason y is given the
    cost of x. The answers cycle through the new plant (C3), the original
    plant (strictly cheaper), plant + {y} (equal cost) and plant + {x, y}
    (costlier, so an error).
    """
    real = benchmark.generate_cell
    answers: list[tuple[SCPRInstance, frozenset[Reason]]] = []
    calls: list[SCPRInstance] = []
    labels = (None, _CHEAPER, _EQUAL, _ERROR)

    def replanted(cell: Cell) -> Iterator[Sample]:
        for sample in real(cell):
            instance = sample.instance
            x, y = sorted(instance.reasons - sample.ground_truth, key=lambda r: r.name)[
                :2
            ]
            costs = {**instance.costs, y: instance.costs[x]}
            instance = replace(instance, costs=costs)
            plant = sample.ground_truth
            choice = (plant | {x}, plant, plant | {y}, plant | {x, y})[len(answers) % 4]
            answers.append((instance, choice))
            yield replace(sample, instance=instance, ground_truth=plant | {x})

    def solve(self: SCPRSolver, instance: SCPRInstance) -> SCPRSolution:
        calls.append(instance)
        chosen = next(answer for known, answer in answers if known == instance)
        cost = math.fsum(instance.costs[r] for r in chosen)
        return SCPRSolution(instance, chosen, cost, cost, {}, frozenset(), "ilp")

    monkeypatch.setattr(benchmark, "generate_cell", replanted)
    monkeypatch.setattr(SCPRSolver, "solve", solve)
    benchmark.run(tmp_path, smoke=True)
    rows = _rows(tmp_path)
    assert [row["c3_classification"] for row in rows] == [
        labels[i % 4] for i in range(6)
    ]
    with (tmp_path / "summary.csv").open(encoding="utf-8", newline="") as stream:
        groups = list(csv.DictReader(stream))
    for group in groups:
        mine = [row for row in rows if row["cell_id"] == group["cell_id"]]
        for label, column in benchmark._LABELS.items():
            found = sum(row["c3_classification"] == label for row in mine)
            assert int(group[column + "_count"]) == found
        assert int(group["c3_count"]) == sum(row["c3"] is True for row in mine)
    columns = ("c3_count", "c3_cheaper_count", "c3_equal_cost_count", "c3_error_count")
    totals = [sum(int(group[column]) for group in groups) for column in columns]
    assert totals == [2, 2, 1, 1]
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(calls) == 6


def test_unknown_solver_phase_stops_the_run(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    known, unknown = _padded(), _padded("experimental")
    monkeypatch.setattr(SCPRSolver, "solve", unknown)
    with pytest.raises(ValueError, match="Unknown solver phase"):
        benchmark.run(tmp_path, smoke=True)
    # Nothing was journalled, so the run resumes once the phase is known.
    assert (tmp_path / "results.jsonl").read_bytes() == b""
    monkeypatch.setattr(SCPRSolver, "solve", known)
    benchmark.run(tmp_path, smoke=True, resume=True)
    assert len(_rows(tmp_path)) == 6


def test_overwrite_is_explicit_and_only_replaces_managed_files(
    tmp_path: Path, solves: list[SCPRInstance]
) -> None:
    other = tmp_path / "unrelated"
    other.write_bytes(b"retain")
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, smoke=True)
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, smoke=True, resume=True)
    with pytest.raises(ValueError, match="Stream 1"):
        benchmark.run(tmp_path, smoke=True, overwrite=True)
    assert not solves
    other.unlink()
    benchmark.run(tmp_path, smoke=True, overwrite=True)
    other.write_bytes(b"retain")
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, smoke=True)
    benchmark.run(tmp_path, smoke=True, overwrite=True)
    assert len(solves) == 12
    assert len(_rows(tmp_path)) == 6
    assert other.read_bytes() == b"retain"


@pytest.mark.parametrize(
    "manifest",
    ["absent", "not JSON", "foreign", "list", "other schema", "oversized"],
)
def test_overwrite_refuses_a_folder_that_is_not_a_stream1_run(
    tmp_path: Path, solves: list[SCPRInstance], manifest: str
) -> None:
    out = tmp_path / "foreign"
    out.mkdir()
    (out / "results.jsonl").write_bytes(b"someone else's data\n")
    ours = benchmark._manifest(SMOKE_GRID, True, None)
    content = {
        "absent": None,
        "not JSON": b"{unfinished",
        "foreign": b'{"tool": "other", "version": 3}\n',
        "list": b"[]\n",
        "other schema": canonical_json({**ours, "schema_version": 1}).encode(),
        "oversized": b"{" + b" " * 16_384 + b"}",
    }[manifest]
    if content is not None:
        (out / "manifest.json").write_bytes(content)
    before = {path.name: path.read_bytes() for path in out.iterdir()}
    with pytest.raises(ValueError, match="Stream 1"):
        benchmark.run(out, smoke=True, overwrite=True)
    assert {path.name: path.read_bytes() for path in out.iterdir()} == before
    assert not solves


def test_overwrite_bounds_the_manifest_it_reads_not_the_size_it_was_told(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "foreign"
    out.mkdir()
    (out / "results.jsonl").write_bytes(b"someone else's data\n")
    ours = canonical_json(benchmark._manifest(SMOKE_GRID, True, None)).encode()
    (out / "manifest.json").write_bytes(ours + b" " * 16_384)
    before = {path.name: path.read_bytes() for path in out.iterdir()}
    stat = Path.stat

    # The manifest grows after its size is read.
    def shrunk(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        info = stat(self, follow_symlinks=follow_symlinks)
        if self.name != "manifest.json":
            return info
        return os.stat_result((*info[:6], len(ours), *info[7:10]))

    monkeypatch.setattr(Path, "stat", shrunk)
    with pytest.raises(ValueError, match="Stream 1"):
        benchmark.run(out, smoke=True, overwrite=True)
    assert {path.name: path.read_bytes() for path in out.iterdir()} == before
    assert not solves


def test_overwrite_replaces_a_stream1_run_made_with_other_settings(
    tmp_path: Path, solves: list[SCPRInstance]
) -> None:
    benchmark.run(tmp_path, smoke=True)
    path = tmp_path / "manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest.update(smoke=False, cells=675, git_commit="a" * 40)
    path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    benchmark.run(tmp_path, smoke=True, overwrite=True)
    assert json.loads(path.read_bytes())["smoke"] is True
    assert len(solves) == 12


def test_cli_rejects_traversal_and_conflicting_flags(tmp_path: Path) -> None:
    out = tmp_path / "run" / ".." / "escape"
    for flags in [[], ["--overwrite", "--resume"]]:
        with pytest.raises(SystemExit) as exc:
            benchmark.main(["--out", str(out), "--smoke", *flags])
        assert exc.value.code == 2
    assert not list(tmp_path.iterdir())


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    """Record the CLI's run requests without solving anything."""
    calls: list[dict[str, object]] = []

    def record(out: Path, **options: object) -> None:
        calls.append({"out": out, **options})

    monkeypatch.setattr(benchmark, "run", record)
    return calls


@pytest.mark.parametrize("flags", [[], ["--smoke", "--full"]])
def test_cli_requires_exactly_one_of_smoke_or_full(
    tmp_path: Path,
    recorded: list[dict[str, object]],
    capsys: pytest.CaptureFixture[str],
    flags: list[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        benchmark.main(["--out", str(tmp_path / "run"), *flags])
    assert exc.value.code == 2
    assert "--full" in capsys.readouterr().err
    assert not recorded
    assert not (tmp_path / "run").exists()


def test_cli_full_flag_selects_the_research_grid(
    tmp_path: Path,
    recorded: list[dict[str, object]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    benchmark.main(["--out", str(tmp_path), "--full"])
    benchmark.main(["--out", str(tmp_path), "--smoke", "--resume"])
    assert [(call["smoke"], call["resume"]) for call in recorded] == [
        (False, False),
        (True, True),
    ]
    with pytest.raises(SystemExit):
        benchmark.main(["--help"])
    help_text = capsys.readouterr().out
    assert "--full" in help_text
    assert "13500 instances" in help_text


@pytest.mark.parametrize(
    "name",
    [
        "run/../escape",
        "run/.. /escape",
        "run/name.",
        "NUL",
        "aux.txt",
        "run/LPT1",
        "run/stream:data",
        "C:relative",
        r"\\synthetic\share\run",
    ],
)
def test_windows_aliases_and_traversal_fail_before_filesystem_access(name: str) -> None:
    with (
        patch.object(_run_files, "_check_path", side_effect=AssertionError),
        pytest.raises(ValueError, match="local output directory"),
    ):
        _run_files.prepare(Path(name), {}, resume=False, overwrite=True)


def test_overwrite_cannot_modify_a_file_outside_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "sibling"
    outside.write_bytes(b"unchanged")
    out = tmp_path / "output"
    out.mkdir()
    target = out / "results.jsonl"
    try:
        target.hardlink_to(outside)
    except PermissionError:
        # Some Windows sandboxes prohibit link creation. Emulate only the
        # target's link metadata and still exercise the whole overwrite path.
        real_lstat = Path.lstat

        def linked_stat(path: Path) -> os.stat_result | SimpleNamespace:
            if path == target:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG, st_nlink=2, st_file_attributes=0
                )
            return real_lstat(path)

        monkeypatch.setattr(Path, "lstat", linked_stat)
    with pytest.raises(ValueError, match="Unsafe output path"):
        benchmark.run(out, smoke=True, overwrite=True)
    assert outside.read_bytes() == b"unchanged"


def test_git_provenance_without_a_checkout(
    tmp_path: Path, solves: list[SCPRInstance], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(benchmark, "_git_commit", lambda root: None)
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, smoke=True, git_commit="invalid")
    commit = "a" * 40
    benchmark.main(["--out", str(tmp_path), "--smoke", "--git-commit", commit])
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["git_commit"] == commit
    assert len(solves) == 6


def test_read_git_revision_from_detached_loose_and_packed_refs(tmp_path: Path) -> None:
    assert benchmark._git_commit(tmp_path) is None
    git = tmp_path / ".git"
    ref = "refs/heads/feature"
    branch = git / ref
    branch.parent.mkdir(parents=True)
    head = git / "HEAD"
    head.write_text("malformed\n", encoding="ascii")
    assert benchmark._git_commit(tmp_path) is None
    head.write_text("b" * 40 + "\n", encoding="ascii")
    assert benchmark._git_commit(tmp_path) == "b" * 40
    head.write_text(f"ref: {ref}\n", encoding="ascii")
    assert benchmark._git_commit(tmp_path) is None
    (git / "packed-refs").write_text(
        "# pack-refs\n" + "c" * 40 + f" {ref}\n", encoding="ascii"
    )
    assert benchmark._git_commit(tmp_path) == "c" * 40
    branch.write_text("d" * 40 + "\n", encoding="ascii")
    assert benchmark._git_commit(tmp_path) == "d" * 40
