# Stream 1 build and verification

The sections from here to "Offline installation and discovery" record the
original build at commit `2569025` (generator version 1, Windows, Python
3.12.10). Their command transcripts are kept as run at that commit. The
[Review](#review) section at the end describes the code as it is now and
supersedes earlier statements where they differ. In particular, the
generator is now version 2, the solver's MIP gap is 0, and the CLI needs
`--smoke` or `--full`. The archive fingerprints below are version 1 values.

## Builder's self-assessment at 2569025

The review revised these verdicts. See [Review](#review).

| Deliverable | Verdict | Evidence |
| --- | --- | --- |
| 1. Parametric generator | Partial | Planting, bounds, taxonomy and reproducible bytes passed on 3.12.10. The same fingerprints still need verification on 3.11 and 3.13. |
| 2. Density and costs | Pass | Independent incidence counts, Gaussian checks and exhaustive small adversarial covers agree with the definitions. |
| 3. C3 agreement | Pass | Hand-built cases distinguish equal or cheaper covers from invalid or costlier answers. |
| 4. Grid | Pass | The product contains 675 cells and 13,500 instances. Time and storage estimates are documented. |
| 5. Archives | Pass | Both versioned formats reconstruct the same samples and preserve conjunctions. |
| 6. Harness | Pass | Six smoke records, a matching manifest and five unchanged files after resume. Tests exclude both fallback phases from certification. |
| 7. Unit tests | Pass | All 154 original passes and 21 original skips were retained. The additions produced 96 passes and two expected failures. Each new module exceeded 95% coverage. |
| 8. Specification | Pass | The design cites the unchanged source lines and explains the gap sign, density, alternative diagnoses and archival changes. |
| 9. Build notes | Pass | The command transcripts match the local logs. Decisions, unresolved questions and verification limits are recorded below. |

**Verification remains partial.** Ruff, Linux-targeted strict mypy and native
strict typing of Stream 1 and its new tests passed. Native project-wide
mypy reported the same five errors in the unchanged backup manager on both
branches. Only Windows with Python 3.12.10 was available. All 997 previously
covered lines in the 23 original files remained covered.

## Scope and decision log

- Started `feat/stream1-parametric-corpus` at local `main`,
  `6700422456fce1c70b5f2344d820169a0c143075`. The working tree was clean.
  No push, merge, pull request or S-03 run is part of this change.
- The controlling baseline is the supplied Windows count, superseding the
  different historical counts in the brief. Before edits,
  `.\.venv\Scripts\python.exe -m pytest -q -rs` reported
  `154 passed, 21 skipped, 1 warning in 1.25s` and
  `TOTAL 1197 200 83%`. All 21 skips were Linux block-device cases in
  `test_backup_manager.py`. The existing pytest-asyncio deprecation was left
  alone. The extra warning concerned write access to the local pytest cache.
  Saved both the supplied XML and a fresh XML report in ignored build storage.
- Work was split among a governor, a researcher, three developers, two
  testers, a security reviewer, a build verifier and a final judge. Each
  developer owned separate files. The design and tests use the specification
  as the contract. See [DESIGN.md](DESIGN.md) for the definitions and line
  references. No changes to the curated generator, solver, safety code,
  packaging, dependencies, CI or specification were planned.
- Rejected raw incidence density because every feasible instance has at
  least one incidence per signal. With seven reasons the minimum raw density
  is 1/7. Counting only extra incidences preserves the entire proposed grid.
  A measured C3 keeps legitimate competing explanations visible. Forcing a
  private signal for each planted reason throughout the grid would let
  structural reduction settle every case before the integer solve.
- The default grid lives in Python so the wheel needs no extra package data.
  Smoke is an explicit small exception to the replication rule. The ignored
  output root is `stream1-output/`. Generated archives and run data stay local.

## Files and review decisions

| File | Change and rationale |
| --- | --- |
| `docs/stream1/DESIGN.md` | Research decisions, derivations, spec cross-references, CLI contract and both archive grammars. |
| `src/cipherrescue/stream1/parametric.py` | Bounded cells, versioned samples, taxonomy, local seed derivation, planted singleton partition over base modes, distractor ANDs, positive costs and (since the review) the version 2 adversarial construction. |
| `src/cipherrescue/stream1/grid.py` | Ordered 675-cell product and a three-cell smoke subset. The smoke cells are research cells C0002, C0178 and C0345, and their two instances equal those cells' first two replicates, so the subset is not independent. |
| `src/cipherrescue/stream1/serialization.py` | Sorted fixed-precision JSON and SCPR text writers, bounded parsers and shared structural checks. |
| `src/cipherrescue/stream1/benchmark.py` | Evaluator, manifest, CLI, per-instance timing and per-cell aggregation. |
| `src/cipherrescue/stream1/_run_files.py` | Local path checks, staged file replacement and a flushed, checksummed results journal. |
| `.gitignore` | Ignore `/stream1-output/`. Use that directory for local runs. Since the review, every run folder also gets its own managed `.gitignore` containing `*`, so custom destinations inside a checkout stay untracked too. |
| `tests/unit/test_stream1_parametric.py` | Check every grid coordinate, independently count incidences, enumerate small adversarial covers and exercise input limits. |
| `tests/unit/test_stream1_serialization.py` | Check portable bytes, exact reconstruction, conjunctions, escaping and malformed or excessive input. |
| `tests/unit/test_stream1_benchmark.py` | Hand-computed C1–C3 cases, certification, manifests, interrupted and repeated runs, corruption and output isolation. |
| `tests/unit/test_stream1_solver_limits.py` | Strict expected failures documenting existing solver behaviour, plus the MIP-gap regression test added in review. |
| `tests/unit/test_stream1_review.py` | Added in review: known-answer checks, real-solver smoke answers, archive, resume and mutation-guard cases. |
| `src/cipherrescue/scpr/lp_solver.py` | Changed in review, with approval: the ILP's HiGHS relative MIP gap is set to 0 (`MIP_OPTIONS`). Nothing else in the solver changed. |
| `docs/stream1/SPEC_EDITS.md` | Added in review: proposed specification edits with exact old and new text. |
| `docs/stream1/BUILD_NOTES.md` | Review ledger, commands, evidence and outstanding decisions. |

### Generator and archive review

- Replicates are independently seeded. The seed excludes replication count,
  so increasing a cell's size preserves the generated prefix. Count still
  appears in the archive and grid hash. The 64-bit digest prefix admits a
  small collision risk. Identity uses grid, cell and index.
- The FDE taxonomy labels possible explanations. Numbered observations are
  deliberately abstract. No physical distributions, device measurements
  or conditional signal likelihoods are inferred. A composite counts as
  one reason even when its description names multiple base modes.
- Random draws use a local stream, explicit Fisher–Yates shuffling and
  decimal Gaussian arithmetic. The six-place cost floor keeps the Gaussian
  positive. Density budgets use integer half-up rounding. The version 1
  adversarial construction tested either a near tie or a misleading first
  greedy choice. It did not guarantee a difficult ILP. The review replaced it
  (generator version 2). No planted reason is reused by
  a distractor, and some sparse cells have unused reasons.
- Checked both encodings of the first replicate of all 675 cells for exact
  equality with the input sample, without a solver. The size projection
  replaces the initial 10–20 KiB per sample assumption. The generation
  time in DESIGN remains a planning estimate, excluding solve time.

```powershell
@'
from cipherrescue.stream1.grid import DEFAULT_GRID
from cipherrescue.stream1.parametric import generate_cell
from cipherrescue.stream1.serialization import dumps_json, dumps_text, loads_json, loads_text
json_bytes = txt_bytes = 0
for cell in DEFAULT_GRID:
    sample = next(generate_cell(cell))
    j, t = dumps_json(sample), dumps_text(sample)
    assert loads_json(j) == loads_text(t) == sample
    json_bytes += len(j.encode()) + 1
    txt_bytes += len(t.encode())
print(len(DEFAULT_GRID), 'first replicates, encoded bytes:',json_bytes, txt_bytes)
print('Projected MiB for both archives:',round((json_bytes + txt_bytes) * 20 / 2**20, 1))
'@ | .\.venv\Scripts\python.exe -
```

```text
675 first replicates, encoded bytes: 2454813 2036021
Projected MiB for both archives: 85.7
```

### Solver checks and known limits

- C1 recomputes coverage using every required member of each pair. C2
  uses candidate minus LP, consistent with a minimisation lower bound.
  Exact integer certification and LP tightness are distinct. An exact
  phase with a positive gap can count while being flagged for analysis.
  The engine does not expose LP status. Zero can mean an LP fallback.
  The harness flags this, without claiming a tight relaxation.
- C3 uses the planted explanation as a feasible cost witness. Equal or
  cheaper covers can disagree legitimately. This comparison cannot
  establish optimality on its own. More expensive or invalid alternatives
  fail the check. The error category for a fallback does not imply an ILP
  implementation defect.
- The two solver limits below were reproduced on hand-built inputs. No
  solver code was changed in the build. The review later set the ILP's MIP
  gap to 0 and added two further limit reports (see Review). In the first case, forcing A leaves A in a
  residual AND with B while excluding it from the variable list. The engine
  falls back to greedy. Generated pairs avoid this pattern. In the second,
  the low-level ILP result reports 1.0 for an optimum of 0.75. The engine
  recomputes 0.75 from selected costs, which the harness checks independently.
  Each test expects only an assertion failure. An unexpected pass fails
  the suite so a future solver change prompts review.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rx --no-cov -o cache_dir=build/governor-cache tests/unit/test_stream1_solver_limits.py
```

```text
XFAIL tests/unit/test_stream1_solver_limits.py::test_forced_reason_in_another_pair_preserves_exact_solve - Reduction leaves a forced reason in a remaining AND pair, causing fallback
XFAIL tests/unit/test_stream1_solver_limits.py::test_low_level_ilp_preserves_fractional_cost - The low-level ILP result rounds the objective to an integer
2 xfailed in 0.27s
```

### Original suite after implementation

The isolated check excludes only the four new modules. The same 21
block-device cases were the only skips. Their source locations appear in
the full run transcript below.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs --no-cov -o cache_dir=build/stream1-audit/original-cache --ignore=tests/unit/test_stream1_parametric.py --ignore=tests/unit/test_stream1_serialization.py --ignore=tests/unit/test_stream1_benchmark.py --ignore=tests/unit/test_stream1_solver_limits.py
```

```text
154 passed, 21 skipped in 0.79s
```

## Reproducibility and security review

The first two developers saved the generator, grid and archive files before
their sessions were interrupted. The governor took over review and final
formatting, and the testers checked the saved implementation against the
design. The harness developer and both testers resumed after interruption.
The tests use deterministic enumeration and fixed fingerprints. Hypothesis
was absent from the existing environment, so no dependency was added.

The archive check below was repeated with `PYTHONHASHSEED` set to 0, 1, 42
and 87654321 in separate processes. All four printed the same pair of
digests. The checked-in assertions apply these same expected bytes across
the CI interpreter matrix. This local check covers only Python 3.12.10.
The review later reproduced the same version 1 digests on Linux with Python
3.11.18, 3.12.3 and 3.13.18. Version 2 digests are in the Review section.

```powershell
$env:PYTHONHASHSEED='0'
.\.venv\Scripts\python.exe -c "from hashlib import sha256; from cipherrescue.stream1.grid import SMOKE_GRID; from cipherrescue.stream1.parametric import generate_cell; from cipherrescue.stream1.serialization import dumps_json, dumps_text; samples=[s for cell in SMOKE_GRID for s in generate_cell(cell)]; print(sha256(''.join(dumps_json(s)+'\n' for s in samples).encode()).hexdigest(), sha256(''.join(dumps_text(s) for s in samples).encode()).hexdigest())"
```

```text
b2f51b83ad4c766d6fdaf60f440cda29425a58183ac5eadaeef20fefd9e2023d 50ab87f2ea100313b5135668a9ecc9542c44bd5693809e607a5797592b884025
```

- The security review checked the new Python files for prohibited imports,
  dynamic execution, runtime network use and global RNG seeding. It found
  Windows path aliases that reached filesystem checks. The final guard
  rejects reserved device basenames, trailing spaces and periods, traversal,
  alternate data streams, UNC paths and drive-relative paths. Existing
  links, reparse points and irregular output files fail validation.
- Use a trusted local directory with one writer. Path checks cannot
  prevent a hostile process swapping paths concurrently. Explicit overwrite
  replaces only the five managed names. A forced process kill can leave
  temporary files. A fresh run refuses a nonempty directory.
- Each result is flushed and synced. Resume requires the same manifest,
  including the source revision. It validates the checksum and positional
  identity of each row and rejects a certified fallback. A partial final
  line is discarded. The other outputs are rebuilt by replaying the generator.
  Hashes identify accidental changes, with no protection against deliberate
  rewriting. The journal is limited to 16,384 bytes per row. Archive readers
  bound individual records and validate versions, dimensions, costs, IDs,
  plant coverage, density and seed consistency. They do not prove that a
  third party generated the record using the published algorithm.
- Manifest discovery reads detached HEAD, loose refs or packed refs directly.
  Use `--git-commit` with the full source revision for wheels or linked
  worktrees without a readable checkout. A revision identifies the commit
  only. Local uncommitted changes are not detected. SciPy's bundled HiGHS
  version comes from a private API. If unavailable it is recorded as null.
  The platform field is the OS family alone, to avoid identifying the host.

The list above describes the build. Since the review, overwrite touches
six managed files, `.gitignore` among them, and only in an empty or
Stream 1 folder. Resume checks each row against its regenerated instance,
and staged files have names that resume and overwrite clear. See
[Review](#review).

## Decisions for the researcher

1. Confirm the proposed levels, normalised density and AND construction
   before freezing the research corpus. Changing those choices requires
   updated generation provenance and fresh archive fingerprints.
2. Confirm that C3 should report alternatives separately and that the
   specification should use the nonnegative integer-minus-LP gap for
   an exact solve. The implementation also separates integer certification
   from tightness.
3. Decide whether to address the two existing solver findings in a separate
   change before S-03. The current construction avoids the forced-reason
   case, and the harness evaluates the engine's recomputed objective.

Review status: item 1 is answered by generator version 2. The levels,
density and AND construction stay, but planting now uses only base modes
and the adversarial family was rebuilt. Item 2 is recorded in DESIGN.md
under "Departures from the specification", with proposed wording in
SPEC_EDITS.md. Item 3 is still open for the two original findings. The
separate MIP-gap finding was fixed.

## Smoke verification

The governor finished the Windows link fixture and smoke run after the
second tester had written the harness tests and checked the archive hashes.
Only the three smoke cells were solved. No full benchmark was run. This
transcript records execution and provenance only. Its Git revision is the
implementation commit. Subsequent test and documentation commits give a
fresh invocation a different revision. Use an empty directory for a new
smoke run, for example `stream1-output/recheck`. To resume, remain on the
original revision and use the original directory.

```powershell
.\.venv\Scripts\python.exe -m cipherrescue.stream1.benchmark --out stream1-output/smoke --smoke
```

```text
Wrote 6 instances across 3 cells.
```

```powershell
Get-Content stream1-output/smoke/manifest.json
```

```json
{"cells":3,"generator_version":1,"git_commit":"de0c2c3f12176b9ab8f290a69420b568b3e73ea9","grid_hash":"b7adb524351cfd09910fef526b9984ba64400604cab249cd757eb14503b39b73","highs_version":"1.12.0","instances":6,"package_version":"0.1.0.dev0","platform":"win32","python_version":"3.12.10","schema_version":1,"scipy_version":"1.18.1","smoke":true}
```

```powershell
$before = Get-ChildItem -File stream1-output/smoke | Sort-Object Name | Get-FileHash
.\.venv\Scripts\python.exe -m cipherrescue.stream1.benchmark --out stream1-output/smoke --smoke --resume
$after = Get-ChildItem -File stream1-output/smoke | Sort-Object Name | Get-FileHash
if ($before.Count -ne 5 -or (Compare-Object $before $after -Property Path,Hash)) { throw 'Resume changed files' }
Write-Output 'All five smoke files are byte-identical after resume.'
```

```text
Wrote 6 instances across 3 cells.
All five smoke files are byte-identical after resume.
```

```powershell
git check-ignore -v -- stream1-output/smoke/manifest.json
```

```text
.gitignore:84:/stream1-output/	stream1-output/smoke/manifest.json
```

The security reviewer independently checked all five local artifacts,
including regular file status, single link counts, archive parity, row
identities, checksums, LF endings and absence of identifying data. All
five paths were ignored and untracked.

### Windows link fixture

The first harness test run ended with `1 failed, 24 passed in 0.77s`.
Windows denied hard-link creation during fixture setup in the sandbox.
A real link outside the sandbox passed its assertion, then pytest failed
to clean up a pre-existing shared temporary path. An isolated base directory
resolved that cleanup error. The following check used a real link.

```powershell
if (Test-Path -LiteralPath 'build/stream1-audit/link-tmp') { throw 'Test directory must be new' }
.\.venv\Scripts\python.exe -m pytest -q --no-cov -o cache_dir=build/stream1-audit/harness-cache --basetemp=build/stream1-audit/link-tmp tests/unit/test_stream1_benchmark.py::test_overwrite_cannot_modify_a_file_outside_the_run
```

```text
1 passed in 0.03s
```

The final test attempts a real link. If creation raises `PermissionError`,
it supplies just the link metadata for the target. Both paths run the
overwrite guard and verify that the sibling remains unchanged. The final
sandbox test run used this metadata fallback and included the extra alias,
journal corruption and recertification tests.

```powershell
.\.venv\Scripts\python.exe -m pytest -q --no-cov -o cache_dir=build/stream1-audit/harness-cache tests/unit/test_stream1_benchmark.py --tb=short
```

```text
40 passed in 1.11s
```

## Quality gates

Commands were run from the repository root in PowerShell with the existing
virtual environment. The gate outputs below retain the existing warning.
The absolute checkout prefix in the warning is replaced by `<repo>` for
privacy. Logs and coverage snapshots are local, ignored verification files.

### Full suite on Windows

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rsx -o cache_dir=build/stream1-audit/pytest-cache
```

```text
<repo>\.venv\Lib\site-packages\pytest_asyncio\plugin.py:306: PytestDeprecationWarning: The configuration option "asyncio_default_fixture_loop_scope" is unset.
The event loop scope for asynchronous fixtures will default to the fixture scope. Future versions of pytest-asyncio will default the loop scope for asynchronous fixtures to "function" scope. Set the default fixture loop scope explicitly in order to avoid unexpected behavior in the future. Valid fixture loop scopes are: "function", "class", "module", "package", "session". Set it to "fixture-scope" to keep the current behavior.

  warnings.warn(PytestDeprecationWarning(_DEFAULT_FIXTURE_LOOP_SCOPE_UNSET))
.........................sssssssssssssssssssss.......................... [ 26%]
........................................................................ [ 52%]
........................................................................ [ 79%]
...................................xx....................                [100%]
=============================== tests coverage ================================
______________ coverage: platform win32, python 3.12.10-final-0 _______________

Name                                         Stmts   Miss  Cover   Missing
--------------------------------------------------------------------------
src\cipherrescue\__init__.py                     3      0   100%
src\cipherrescue\detection\__init__.py          54     54     0%   16-155
src\cipherrescue\orchestration\__init__.py      69      0   100%
src\cipherrescue\plugins\__init__.py            35      4    89%   126-128, 152
src\cipherrescue\plugins\_base.py                2      2     0%   2-4
src\cipherrescue\plugins\luks2_plugin.py        14      2    86%   37, 73
src\cipherrescue\safety\__init__.py              3      0   100%
src\cipherrescue\safety\_hashing.py             13      0   100%
src\cipherrescue\safety\audit_log.py            73      1    99%   180
src\cipherrescue\safety\backup_manager.py      161     85    47%   55-56, 61-64, 69-79, 84-87, 105-116, 125-128, 133-137, 141-149, 156-159, 200, 277-290, 294-307, 328-368
src\cipherrescue\safety\credentials.py         116     13    89%   46-50, 57-58, 64, 105, 112-114, 126
src\cipherrescue\safety\write_blocker.py        89      0   100%
src\cipherrescue\scpr\__init__.py                6      0   100%
src\cipherrescue\scpr\_extract_reasons.py        9      0   100%
src\cipherrescue\scpr\_thesis_instance.py       15      0   100%
src\cipherrescue\scpr\engine.py                 82      1    99%   220
src\cipherrescue\scpr\file_handler.py           82     17    79%   63-64, 86, 90-91, 153-159, 181, 213, 220, 224, 245-246
src\cipherrescue\scpr\lp_solver.py             102      9    91%   91-97, 282-283, 317-318
src\cipherrescue\scpr\reduction.py              68      0   100%
src\cipherrescue\scpr\types.py                  65      0   100%
src\cipherrescue\stream1\__init__.py             2      0   100%
src\cipherrescue\stream1\_run_files.py          85      1    99%   40
src\cipherrescue\stream1\benchmark.py          128      6    95%   105, 122-123, 256-257, 261
src\cipherrescue\stream1\generator.py          118      3    97%   365, 442, 451
src\cipherrescue\stream1\grid.py                 3      0   100%
src\cipherrescue\stream1\parametric.py         120      1    99%   112
src\cipherrescue\stream1\serialization.py      145      6    96%   42, 47, 89, 192, 205, 215
src\cipherrescue\tui\__init__.py                16      8    50%   34-44, 48
--------------------------------------------------------------------------
TOTAL                                         1678    213    87%
Coverage XML written to file coverage.xml
=========================== short test summary info ===========================
SKIPPED [1] tests\unit\test_backup_manager.py:135: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:140: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:147: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:152: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:157: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:167: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:173: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:179: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:196: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:202: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:208: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:214: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:219: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:224: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:229: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:273: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:276: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:279: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:282: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:306: block-device handling is Linux-only
SKIPPED [1] tests\unit\test_backup_manager.py:312: block-device handling is Linux-only
XFAIL tests/unit/test_stream1_solver_limits.py::test_forced_reason_in_another_pair_preserves_exact_solve - Reduction leaves a forced reason in a remaining AND pair, causing fallback
XFAIL tests/unit/test_stream1_solver_limits.py::test_low_level_ilp_preserves_fractional_cost - The low-level ILP result rounds the objective to an integer
250 passed, 21 skipped, 2 xfailed in 4.47s
```

### Per-file coverage and skip identity

For this comparison `supplied.xml` was a copy of the pre-existing
`coverage.xml`, `baseline.xml` was saved after the pre-edit run, and
`baseline.log` and `pytest.log` were the corresponding captured transcripts.
The two XML baselines are identical at the statement level. All original
hits were retained. The new set adds 96 passing cases and two expected
failures. No new skips were introduced.

```powershell
@'
from pathlib import Path
from xml.etree import ElementTree as ET
root=Path("build/stream1-audit")
def read(path):
    return {c.attrib["filename"]:{int(line.attrib["number"]):int(line.attrib["hits"]) for line in c.findall("lines/line")} for c in ET.parse(path).findall("packages/package/classes/class")}
old=read(root/"baseline.xml")
assert old==read(root/"supplied.xml")
new=read("coverage.xml")
for file, lines in old.items():
    assert new[file].keys()==lines.keys(), file
    lost={n for n,v in lines.items() if v and not new[file][n]}
    assert not lost,(file,lost)
print(f"Existing files: {len(old)}. Previously covered lines retained: {sum(sum(bool(v) for v in row.values()) for row in old.values())}. Coverage regressions: 0.")
def skips(name):
    return sorted(line for line in (root/name).read_text(encoding="utf-8").splitlines() if line.startswith("SKIPPED "))
assert skips("baseline.log")==skips("pytest.log")
print(f"Unchanged skip entries: {len(skips('pytest.log'))}.")
for file in sorted(new.keys()-old.keys()):
    hits=sum(bool(v) for v in new[file].values())
    print(f"{file}: {hits}/{len(new[file])} = {100*hits/len(new[file]):.2f}%")
    assert hits >= .9*len(new[file])
'@ | .\.venv\Scripts\python.exe - *> build/stream1-audit/compare.log
$rc=$LASTEXITCODE
Get-Content build/stream1-audit/compare.log
exit $rc
```

```text
Existing files: 23. Previously covered lines retained: 997. Coverage regressions: 0.
Unchanged skip entries: 21.
stream1/_run_files.py: 84/85 = 98.82%
stream1/benchmark.py: 122/128 = 95.31%
stream1/grid.py: 3/3 = 100.00%
stream1/parametric.py: 119/120 = 99.17%
stream1/serialization.py: 139/145 = 95.86%
```

### Ruff 0.15.17

The first runs exited successfully with local cache write warnings. These
repeats used a writable ignored cache. Rules and file selection were unchanged.

```powershell
$env:RUFF_CACHE_DIR='build/stream1-audit/ruff-cache'; .\.venv\Scripts\ruff.exe check .
```

```text
All checks passed!
```

```powershell
$env:RUFF_CACHE_DIR='build/stream1-audit/ruff-cache'; .\.venv\Scripts\ruff.exe format --check .
```

```text
48 files already formatted
```

### Strict mypy 2.4.1

The full native Windows check failed on five POSIX attributes in the
unchanged backup manager. All five diagnostics also occur on the base
revision. No suppression or type setting was added. The Linux target used
by CI passes locally, as do the native Stream 1 package and all new tests.
A Linux typing target does not exercise Linux runtime behaviour.

```powershell
.\.venv\Scripts\mypy.exe src/
```

```text
src\cipherrescue\safety\backup_manager.py:144: error: Module has no attribute "major"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:144: error: "stat_result" has no attribute "st_rdev"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:144: error: Module has no attribute "minor"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:146: error: Module has no attribute "major"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:146: error: Module has no attribute "minor"  [attr-defined]
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Found 5 errors in 1 file (checked 28 source files)
```

```powershell
.\.venv\Scripts\mypy.exe --platform linux --cache-dir build/stream1-audit/mypy-linux-cache src/
```

```text
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 28 source files
```

```powershell
.\.venv\Scripts\mypy.exe --cache-dir build/stream1-audit/mypy-stream1-cache src/cipherrescue/stream1/
```

```text
pyproject.toml: note: unused section(s): module = ['cipherrescue.plugins.luks2_plugin', 'cipherrescue.tui', 'click', 'onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 7 source files
```

```powershell
.\.venv\Scripts\mypy.exe --strict --cache-dir build/stream1-audit/typed-tests src/cipherrescue/stream1/ tests/unit/test_stream1_benchmark.py tests/unit/test_stream1_solver_limits.py tests/unit/test_stream1_parametric.py tests/unit/test_stream1_serialization.py
```

```text
pyproject.toml: note: unused section(s): module = ['cipherrescue.plugins.luks2_plugin', 'cipherrescue.tui', 'click', 'onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 11 source files
```

### Native mypy on the base revision

```powershell
git archive --format=zip --output=build/stream1-audit/main-input.zip main -- pyproject.toml src/cipherrescue
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
.\.venv\Scripts\python.exe -m zipfile -e build/stream1-audit/main-input.zip build/stream1-audit/main-src
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$mypy=(Resolve-Path '.venv/Scripts/mypy.exe').Path
Push-Location build/stream1-audit/main-src
try {
    & $mypy src/ *> ../mypy-main.log
    $rc=$LASTEXITCODE
    Get-Content ../mypy-main.log
    exit $rc
} finally { Pop-Location }
```

```text
src\cipherrescue\safety\backup_manager.py:144: error: Module has no attribute "major"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:144: error: "stat_result" has no attribute "st_rdev"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:144: error: Module has no attribute "minor"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:146: error: Module has no attribute "major"  [attr-defined]
src\cipherrescue\safety\backup_manager.py:146: error: Module has no attribute "minor"  [attr-defined]
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Found 5 errors in 1 file (checked 23 source files)
```

## Offline installation and discovery

The only usable interpreter found was Python 3.12.10 in the existing virtual
environment. The launcher reported `No installed Pythons found!` for `py -0p`.
The PATH, Python installation directory, registry and common Python manager
directories had no 3.11 or 3.13. The checked-in workflow covers Linux on
3.11, 3.12 and 3.13. Those jobs were not run locally.

The wheel build used pre-existing pip cache files only. Install into an
empty directory from copies of the package inputs so the backend leaves
the source tree alone. The CLI check ran in the checkout's parent directory.
`-P -S` omits working-directory and editable-install resolution. The wheel
target precedes the existing dependency directory on `PYTHONPATH`.
No dependency or packaging changes were needed. The existing licence table
and classifiers triggered setuptools deprecation warnings. The installation
command below shows the filtered build output. Start each PowerShell block
at the repository root in a fresh shell. The final target and source copy
must be absent for the clean-install check.

An initial offline wheel trial succeeded while the output module was
changing. The final build below used fresh directories. The cache check
also verified the staged copies against the local cache.

```powershell
@'
from pathlib import Path
import shutil, zipfile
wheels = Path("build/stream1-audit/wheelhouse")
wheels.mkdir(exist_ok=True)
for body in (Path.home()/"AppData/Local/pip/cache/http-v2").rglob("*.body"):
    if not zipfile.is_zipfile(body):
        continue
    with zipfile.ZipFile(body) as z:
        for name in ("setuptools-84.2.1", "wheel-0.48.0", "packaging-26.4"):
            if f"{name}.dist-info/WHEEL" in z.namelist():
                dst = wheels / f"{name}-py3-none-any.whl"
                if not dst.exists():
                    shutil.copyfile(body, dst)
                assert dst.read_bytes() == body.read_bytes()
                print(dst.name)
assert len(list(wheels.glob("*.whl"))) == 3
'@ | .\.venv\Scripts\python.exe -
```

```text
setuptools-84.2.1-py3-none-any.whl
packaging-26.4-py3-none-any.whl
wheel-0.48.0-py3-none-any.whl
```

```powershell
@'
from pathlib import Path
import shutil
source=Path('build/stream1-audit/wheel-final')
source.mkdir()
for name in ('pyproject.toml','README.md','LICENSE'):
    shutil.copyfile(name,source/name)
shutil.copytree('src/cipherrescue',source/'src/cipherrescue',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
'@ | .\.venv\Scripts\python.exe -
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$audit = (Resolve-Path 'build/stream1-audit').Path
$env:PIP_DISABLE_PIP_VERSION_CHECK='1'
$env:PIP_NO_INDEX='1'
$env:TEMP = (New-Item -ItemType Directory -Force "$audit/tmp").FullName
$env:TMP = $env:TEMP
if (Test-Path -LiteralPath "$audit/target-final") { throw 'Installation target already exists' }
.\.venv\Scripts\python.exe -m pip install --no-index --no-cache-dir --find-links "$audit/wheelhouse" --no-deps --target "$audit/target-final" "$audit/wheel-final" *> "$audit/install-final.log"
$rc=$LASTEXITCODE
Get-Content "$audit/install-final.log" | Select-String -Pattern "Successfully |ERROR:"
exit $rc
```

```text
Successfully built cipherrescue
Successfully installed cipherrescue-0.1.0.dev0
```

```powershell
$audit = (Resolve-Path 'build/stream1-audit').Path
$python = (Resolve-Path '.venv/Scripts/python.exe').Path
$env:PYTHONPATH = "$audit/target-final;" + (Resolve-Path '.venv/Lib/site-packages').Path
Push-Location ..
try {
    & $python -B -P -S -c "from pathlib import Path; import sys; from cipherrescue.stream1 import benchmark; p=Path(benchmark.__file__); assert p.is_relative_to(Path(sys.argv[1])); print(p.relative_to(Path(sys.argv[1]))); print('Correct wheel import')" "$audit/target-final" *> "$audit/cli-final.log"
    if ($LASTEXITCODE -ne 0) { Get-Content "$audit/cli-final.log"; exit $LASTEXITCODE }
    & $python -B -P -S -m cipherrescue.stream1.benchmark --help *>> "$audit/cli-final.log"
    $rc=$LASTEXITCODE
    Get-Content "$audit/cli-final.log"
    exit $rc
} finally { Pop-Location }
```

```text
cipherrescue\stream1\benchmark.py
Correct wheel import
usage: benchmark.py [-h] --out OUT [--smoke] [--git-commit GIT_COMMIT]
                    [--resume | --overwrite]

Verify Stream 1 SCPR solutions and record a resumable local run. Use python -m
cipherrescue.stream1.benchmark --smoke --out stream1-output. Omitting --smoke
requests the entire research grid. See docs/stream1/DESIGN.md.

options:
  -h, --help            show this help message and exit
  --out OUT             Local output directory
  --smoke               Run the six-case check
  --git-commit GIT_COMMIT
                        Full source revision for installed wheels
  --resume              Reuse completed rows
  --overwrite           Replace managed files
```

```powershell
@'
from pathlib import Path
import ast
for path in [*Path('src/cipherrescue/stream1').glob('*.py'),*Path('tests/unit').glob('test_stream1*.py')]:
    ast.parse(path.read_text(encoding='utf-8'), feature_version=(3,11))
print('Stream 1 sources and tests parse as Python 3.11 syntax')
for src in sorted(Path('src/cipherrescue/stream1').glob('*.py')):
    dst=Path('build/stream1-audit/target-final/cipherrescue/stream1')/src.name
    assert dst.read_bytes()==src.read_bytes()
    print(src.name, 'identical')
'@ | .\.venv\Scripts\python.exe - *> build/stream1-audit/wheel-compare.log
$rc=$LASTEXITCODE
Get-Content build/stream1-audit/wheel-compare.log
exit $rc
```

```text
Stream 1 sources and tests parse as Python 3.11 syntax
__init__.py identical
_run_files.py identical
benchmark.py identical
generator.py identical
grid.py identical
parametric.py identical
serialization.py identical
```

The existing Linux workflow still targets Python 3.11–3.13 with the
original lint, type and test configuration. The syntax check and fixed
archive fingerprints support that matrix, but CI and cross-interpreter
byte equality remain unverified here. No CI or dependency file changed.
The review has since run the CI steps and checked byte equality on Linux
with Python 3.11, 3.12 and 3.13. See [Review](#review).

## Review

An independent review checked the branch at `2569025` against the
specification and the build's own claims. It then fixed what it confirmed
on this branch. Code fixes came with tests written to fail first. Nothing
was pushed. This section describes the code as it now is.

### Verdict

Ready for you to push and open a pull request. The review left no blocking
defect in the code. Strict xfails pin the two solver limits, and the
hardening items under "Open decisions" are yours to settle. Merge after
CI passes on Python 3.11 to 3.13 for the pull request. Nothing was checked
on Windows.

| Deliverable | Verdict | Evidence |
| --- | --- | --- |
| 1. Parametric generator | Pass | Version 2 plants only base modes. The plant was the unique optimum in 1,260 of 1,260 probe samples and in a separate brute force over 225. Archives are byte-identical across processes, hash seeds and Python 3.11, 3.12 and 3.13. Gaussian draws no longer read the global decimal context (`5375a25`). 48,024 adversarial samples beyond the grid generated without error. |
| 2. Density and costs | Pass, with a caveat | Density and budget follow their definitions exactly. At `2569025` the adversarial family failed: a full-cover lure beat the plant in 210 of 225 cells. In version 2 greedy's ratio to the ILP beats uniform costs in 224 of 225 structures (k = 1: 3.28 against 1.10). The LP gap beats uniform only where a gadget exists, and is lower in the 32 k ≥ 2 cells without one. You accepted this. |
| 3. C3 agreement | Pass | Known answers for ties, cheaper, costlier and invalid covers, AND pairs included. One label covers ties and cheaper alternatives (open decision 7). |
| 4. Grid | Pass | 675 cells and 13,500 instances. Run time and disk are now measured, below. The smoke cells repeat three research cells; DESIGN.md says so. |
| 5. Archives | Pass | Exact round trip. Loaders accept only the canonical encoding. 20,000 fuzzed inputs per loader per Python raised only `ValueError`. Version 1 archives are rejected. |
| 6. Harness | Pass | `ilp_approx` and `greedy` are never certified. Resume checks every kept row against its regenerated instance; 1,350 genuine rows per Python passed and 13 of 16 forgeries were refused. The three accepted keep the row consistent, and one relabels the solver phase, which cannot be recomputed without solving. A later external review found a costlier cover accepted as an alternative, fixed in `079d0bb`. All path attacks were refused. Open: decisions 3 to 6. |
| 7. Unit tests | Pass | 780 passed and 3 strict xfails on three Pythons at `079d0bb`; 777 at `26b8312`, run separately by three reviewers. Total coverage 93%, new modules 97–100%, `scpr/lp_solver` 91%. No new suppressions. The mutation run used an earlier tree, not the final one. |
| 8. Specification | Pass | The `.tex` is unchanged (SHA-256 `11372738…c4ae`). DESIGN.md cites spec lines and lists 11 departures. Each OLD line in SPEC_EDITS.md occurs once, at its stated line. |
| 9. Build notes | Pass | Build-time sections are marked as the `2569025` record and corrected where they would mislead. This section states what the review ran and found. |

### Findings and fixes

| Finding | Fix | Commit |
| --- | --- | --- |
| Gaussian costs depended on the process-wide `decimal.DefaultContext` (a caller's rounding or traps changed the corpus bytes or raised `Inexact`) | Fully specified decimal context | `5375a25` |
| HiGHS default relative MIP gap 1e-4 let an exact phase return a near-tie cover 3e-4 above the optimum | `mip_rel_gap` 0, recorded in the manifest | `d235755`, `cdf5d25`, `73f254d` |
| Engine greedy fallback credits an AND pair when any one reason is selected | Not changed (solver). Strict xfail documents it | `d40e68d` |
| Resume trusted saved rows: a row with a recomputed checksum could carry contradictory flags, missing keys, wrong types, overflowing integers or inconsistent numbers | Each kept row is checked against the regenerated instance: keys, types, bounded numbers, C1/C3 recomputed with AND semantics, objective, gap and flag implications | `68d6dde`, `3e40c46` |
| A killed run left anonymous temporary files that resume and overwrite ignored | Staged files are named `.stream1-<name>-xxxxxxxx.partial`. Leftovers are checked and removed | `6ace865`, `79978d9` |
| A non-finite LP bound aborted the run and made it unresumable | Non-finite values stored as null, never certified, always reviewed | `0a7b986` |
| Run tests used only a fake solver | Real-solver smoke answers pinned. Mutation survivors killed | `712f8ba`, `a4af7d3` |
| Adversarial family contradicted spec lines 1695–1696: a full-cover lure beat the plant, greedy was barely misled (mean ratio 1.002) and the LP gap was zero in every sampled instance | Generator version 2: plant unique optimum, greedy traps, odd-cycle gadget, exact filler budget | `57f7255` |
| Planted reasons could be composite labels F08–F35 | Plant only base modes F01–F07 (generator version 2) | `7b4a40c` |
| Loaders accepted non-canonical encodings | Records must equal the canonical encoding | `9b10813` |
| Omitting `--smoke` started the full grid | `--smoke` or `--full` required | `d75bf13` |
| Run folders inside a checkout showed as untracked | Managed `.gitignore` containing `*` | `038e7be` |
| `--overwrite` deleted managed-name files in any folder | Only in an empty folder or a Stream 1 run folder. Manifest read bounded | `8b9710b`, `1642f6d` |
| A raw byte order mark inside a test string | Written as an escape | `a80222c`, `1891499` |
| DESIGN.md: run time missing, departures undeclared, density comparability, smoke independence, worktree provenance, unchecked solver outputs on resume | Updated | `4b4985e`, `48e38ed`, `26b8312`, `d7dd074` |
| BUILD_NOTES.md: self-verdicts and build-time statements read as current | Marked as the `2569025` record and corrected | `0c8ea34` |
| Specification errata (gap sign, certificate argument, undefined density, "known optimum") | Proposed in SPEC_EDITS.md. `.tex` unchanged | `362c592` |
| Resume accepted a row labelled an equal or cheaper alternative whose cover cost more than the plant, or whose objective was null (external review at `732f073`) | The label now needs a cover with a finite cost no higher than the plant's, recomputed from the instance. All 1,350 genuine rows, 220 of them alternatives, still pass | `079d0bb` |

### Decisions taken during the review

- Adversarial costs rebuilt as generator version 2. Its acceptance was
  checked with probes written separately from the implementation. The plant
  was the unique optimum in all 1,260 tested samples (brute force for
  r ≤ 14, a no-good MILP above). In the 118 gadget cells greedy paid 1.33
  to 4.45 times the plant. Greedy's ratio beat uniform costs in 75 of 75
  k = 1 structures and 149 of 150 k = 2–3 structures. The LP gap beat
  uniform in 103 of 118 gadget structures. These are generator diagnostics
  from two solves per cell, not benchmark results.
- Adversarial acceptance: you asked for a larger gap than uniform costs on
  the same structures. The LP gap meets that in 123 of 225 structures: 103
  of 118 gadget structures, 19 of 75 k = 1 structures and 1 of the 32 k ≥ 2
  structures without a gadget. You accepted the construction as documented
  after review. Analyses report the gadget-only gap (DESIGN.md, Costs and
  ambiguity).
- Gadget versus traps: when the cheap reasons cannot give every block a
  trap, traps take priority. This leaves 118 of 225 adversarial cells with a
  gadget. No k = 1 cell has one.
- The LP gap that conjunctions add in dense adversarial cells is accepted
  and documented (DESIGN.md, Costs and ambiguity).
- The solver's relative MIP gap is 0. This is the only solver change. You
  had approved an absolute gap of 0 as well. It was not set, because SciPy
  forwards it only with a warning and stress tests left the same residual of
  at most 1e-6 either way. You accepted this after review.
- Hardening: `--full` required, a managed `.gitignore`, overwrite limited to
  Stream 1 folders, canonical-only loaders.
- Version 1 archives are rejected, not converted.

### Solver limits

**Relative MIP gap (fixed).** Under the default gap a constructed near-tie
instance (11 signals, 6 reasons) returned 20.000499 with phase `ilp`, while
enumeration gives 20.000196. With `mip_rel_gap` 0 it returns the optimum.
That instance is now a regression test. On 1,350 grid samples no answer
changed and the slowest cells took the same time. SciPy's `linprog` passes
HiGHS's absolute gap and feasibility tolerance only with a warning, so both
stay at 1e-6. In 3,000 stress instances built with costs one unit apart,
seven exact answers were one cost unit (1e-6) above the optimum. None
occurred in grid samples. Such a row has δ above 1e-9 and is flagged for
review. Closing this would need a further solver change.

**Greedy fallback ignores AND (open).** When the ILP raises, which on
current inputs happens only through the forced-reason limit, the engine
falls back to a greedy cover. That greedy credits an AND pair as soon as any
one of its reasons is selected, so it can return a non-cover. On a
3-signal, 4-reason instance it returns {A, B} and leaves W uncovered. No
generated instance reaches it, because no pair but a plant's own names a
planted reason. The harness recomputes coverage with AND semantics and never
certifies a fallback, so such a row is recorded as C1 false, flagged and
classified as an engine error. A strict xfail pins it.

### Run time and storage

Measured on a 4-core Xeon at 2.3 GHz, one process, from timed samples of
every cell. The full grid was generated but not solved. Generation takes
14.8 s and solving about 200 s, so the full grid needs about 3.6 minutes,
at most 4.4 minutes. The slowest sampled instance took 557 ms. The ILP
has no time limit and the CLI prints nothing until it finishes; the line
count of `results.jsonl` (13,500 when done) shows progress. A run folder
takes about 91 MiB: `corpus.jsonl` 49,075,578 bytes, `corpus.txt`
40,708,892 bytes, `results.jsonl` about 5.5 MiB, `summary.csv` about 43 KB
and `manifest.json` about 400 bytes.

Generation is byte-identical on Linux with Python 3.11.18, 3.12.3 and
3.13.18. The version 2 archive digests (SHA-256) are:

| Archive | Digest |
| --- | --- |
| Full grid `corpus.jsonl` | `88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2` |
| Full grid `corpus.txt` | `9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34` |
| Smoke `corpus.jsonl` | `6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da` |
| Smoke `corpus.txt` | `46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030` |

The PowerShell command under "Reproducibility and security review" prints
the smoke pair. The version 2 values have not been checked on Windows.

S-03, from the root of a clean checkout of the final commit with a venv built
from the lockfile (PowerShell):

```powershell
$sha = git rev-parse HEAD
$out = "stream1-output/s03-$($sha.Substring(0,12))"
.\.venv\Scripts\python.exe -m cipherrescue.stream1.benchmark --full --out $out --git-commit $sha
```

After an interruption, run the same command with `--resume`, on the same
commit and venv.

### Reproducing the gates

These are the CI commands. Run them from a venv built from the lockfile:

```sh
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps -e .
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/
python -m pytest tests/unit/ -v --cov=src/cipherrescue --cov-report=xml
python -m cipherrescue.stream1.benchmark --smoke --out stream1-output/smoke-check
```

On Linux with Python 3.11.18, 3.12.3 and 3.13.18, at the last code commit
(`079d0bb`): ruff and format clean (49 files), mypy strict clean on `src/`
(28 files) and on `src/` plus the new tests (34 files), 780 passed and 3
strict xfails, total coverage 93%. Coverage of the new and changed modules:
`parametric` 99%, `serialization` 98%, `benchmark` 97%, `_run_files` 99%,
`grid` 100%, `scpr/lp_solver` 91%. The 13 test files on `main` pass
unchanged (175 tests). At `26b8312`, before that last fix, a fresh clone with
fresh lockfile venvs gave the same results (777 passed then), and the built
wheel's 28 modules matched the tree. Neither check was repeated at `079d0bb`.
CI (Ubuntu, Python 3.11 to 3.13) runs when a pull request to `main`
opens and has not run on this branch. No gate was run on Windows.

### Open decisions

Ranked by how much they could affect S-03 or how it is read. None blocks a
smoke run.

Release 0.1.0 resolved three of them. Decision 1: E1–E8 are applied to the
specification and E9 and E10 are not (see SPEC_EDITS.md). Decision 4: the
manifest is schema 2 and resume refuses a schema 1 folder. Decision 7: C3
now labels `cheaper_alternative` and `equal_cost_alternative` separately,
each row records `planted_overlap`, and `summary.csv` counts phases and C3
classes per cell. The corpus bytes did not change. The table below is kept
as written at review time.

| # | Decision | Options and trade-offs |
| --- | --- | --- |
| 1 | Apply SPEC_EDITS.md | E1–E3 and E5–E8 are needed. E4 applies while `certified` counts exact answers with a positive gap, as implemented. E9 and E10 are optional. Apply them in a separate specification commit. Until then DESIGN.md lists every departure. |
| 2 | The two original solver limits: the forced-reason failure and the greedy fallback's AND handling | Defer and keep the strict xfails: no generated instance reaches either, and the harness never certifies such a row. Or fix them in a separate engine change before S-03. |
| 3 | Overwrite recognises a Stream 1 folder by its manifest's keys and schema version only, so `--smoke --overwrite` replaces a full run and a lookalike manifest passes. Only the six managed files and staged leftovers are deleted | Refuse unless the grid hash and `smoke` flag match. Or accept: a full run takes about four minutes to repeat, and the S-03 commands use a fresh folder. |
| 4 | Manifest `schema_version` stays 1 although `solver_options` was added | Bump to 2 before any S-03 result is published: a code change and a re-gate. Or keep 1: old run folders fail resume and must be removed by hand, as now. |
| 5 | Resume follows a symlink swapped in after the path check (no `O_NOFOLLOW`) | Accept under the single-writer model. Or add `O_NOFOLLOW` on POSIX; Windows has no equivalent. |
| 6 | File modes: `results.jsonl` follows the umask (usually 0644); the other managed files are 0600 | Make them consistent. 0600 suits a private machine, the umask a shared results folder. |
| 7 | C3 has one label for ties, cheaper alternatives and partial overlaps, and the summary has no δ, phase or class breakdown | Split the label and add a breakdown in `benchmark.py`. Or derive both from `results.jsonl` during analysis. |
| 8 | Provenance: `git_commit` is null in a linked worktree or wheel install, a dirty tree is not recorded, NumPy's version is not in the manifest | Warn on stderr and record both. Or keep the documented rule: run S-03 from a clean, normal checkout. |
| 9 | Version 1 archives are rejected | Keep: no version 1 result is meant for publication. Or add read support. |
| 10 | No per-instance ILP time limit and no progress output | Keep: the slowest sampled instance took 557 ms. Or add both; a time limit changes what an exact phase means. |
| 11 | Low priority | Make `MIP_OPTIONS` read-only. Widen the exception handling in `_highs_version`. Keep Windows naming rules on Linux for portability, or apply them only on Windows; reword the "traversal" message for names such as `a:b` either way. Check `solution.instance` in `evaluate`. Add a coverage threshold and mypy on tests to CI. Trim the builder's workflow narrative in this file. |
