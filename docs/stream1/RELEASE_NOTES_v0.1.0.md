# Release notes: CipherRescue 0.1.0, Stream 1 synthetic corpus

Branch `release/stream1-v0.1.0`, from main at
`76e7f2eedcb4eb9588b6de81d47ed9afc3dbff11`. The sections below were written
before the merge and keep the branch's commit hashes, which GitHub retains
through pull request #7.

## Release record

- Merged into main as `683040223b35cacd3b38cebec7ea12a2d2c02134` (pull
  request #7, squash merge, 12 December 2026). CI passed on main: Lint and
  Test on Python 3.11, 3.12 and 3.13.
- Tag `v0.1.0` (annotated, tag object `7ecc52b`) points at that commit.
- Corpus deposited on Zenodo: https://doi.org/10.5281/zenodo.25109889. The deposit holds
  `corpus.jsonl`, `corpus.txt` and `DATASET.md` as at tag `v0.1.0`; the
  Deposit files table below gives their digests. The repository copy of
  `DATASET.md` has changed since (it now cites the DOI), so its digest no
  longer matches the archived file.
- Windows check, run on the merged commit `6830402` before the DOI was
  added. The `DATASET.md` digest below is therefore that of the copy at
  tag `v0.1.0`, the archived file, not of the current repository copy:

  ```text
  Get-FileHash stream1-output/win-check/corpus.jsonl, stream1-output/win-check/corpus.txt -Algorithm SHA256
  SHA256  88E72A4B53AB7010B4D428AA5C81633B67C982D0B163AD0537382DDC9C47BAD2  ...corpus.jsonl
  SHA256  9E3F7763EFC77366A2A1C29F41E99055EB7C1AA4FCC56B5653A68C73154B1F34  ...corpus.txt
  Get-FileHash docs\stream1\DATASET.md -Algorithm SHA256
  SHA256  4CFB69D44A2C5435759AD6E807E6B4D6B198DDE0AD6BBD1EE975BE7A0AE5428F  ...DATASET.md
  ```

  Both corpus digests match Linux. The Python version of that run was not
  recorded.

## What the release contains

- Package version 0.1.0 with matching `CITATION.cff` and `.zenodo.json`.
- The Stream 1 corpus, 13,500 synthetic SCPR instances, described for readers
  of the deposit in [DATASET.md](DATASET.md). The corpus bytes are unchanged
  from main.
- Specification edits E1–E8 applied to
  `docs/spec/CipherRescue_Comprehensive_Specification_v10.tex`.
- Manifest schema 2, split C3 labels, a planted-overlap count per row and
  per-cell phase and C3 class counts in `summary.csv`. These change the run's
  results files only.

## Deposit files

These are the files archived on Zenodo. `DATASET.md` is the copy at tag
`v0.1.0`, which was hashed before upload; check a downloaded copy against
this table, not against the current repository file. Zenodo lists MD5
checksums, so the table gives both.

| File | Size (bytes) | SHA-256 | MD5 |
| --- | --- | --- | --- |
| `corpus.jsonl` | 49,075,578 | `88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2` | `70a14f77d7d1942b9454702395f37178` |
| `corpus.txt` | 40,708,892 | `9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34` | `407aed541ac315a47a8c66fabf132514` |
| `DATASET.md` | 9,696 | `4cfb69d44a2c5435759ad6e807e6b4d6b198dde0ad6bbd1ee975be7a0ae5428f` | `c1e13b5d9204e5ae17104ec6dd95adaa` |

The `DATASET.md` digest is for the file with LF line endings, as committed.
A Windows checkout with `core.autocrlf` gives CRLF and a different digest;
the content is the same. The corpus files are written by Python with LF on
every platform.

## Changes on the branch

| Task | Commit | Change |
| --- | --- | --- |
| T4 | `4e054f9` | E1–E8 applied to the specification, E4 included, E9 and E10 not. SHA-256 before `11372738787795ee31e6e4de360107fba01841552d3a52253bb5d20c366dc4ae`, after `32b7daf6dc0940e005c4763f757bae90fc1e9712583e53dc89127ea539893371`. Eight single-line replacements; each OLD line occurred exactly once |
| T4 | `828b4cf` | SPEC_EDITS.md records the applied edits and hashes. DESIGN.md drops the five departures the edits resolved |
| T1 | `b1ff56f` | Version 0.1.0 in `pyproject.toml` and `src/cipherrescue/__init__.py`. `CITATION.cff`: version, release date, a data reference for the corpus without a DOI, and two schema fixes to existing references (`note` to `notes`, `repository: "Zenodo"` to `publisher`) |
| T2 | `7270f1c` | Manifest `schema_version` 2. Resume refuses a schema 1 folder and asks for a fresh run folder. Corpus `SCHEMA_VERSION` stays 1 |
| T3 | `01c377b` | `cheaper_alternative` and `equal_cost_alternative` replace the single label. `planted_overlap` per row. Summary counts by phase and C3 class. Resume recomputes both and refuses a forged label or count |
| T3 | `c31c769` | DESIGN.md describes schema 2, the labels and the new counts |
| T5 | `b008d2f` | DATASET.md, and the README status line |
| T6 | `030ff36` | `.zenodo.json` |
| T6 | `88daf9b` | BUILD_NOTES.md marks open decisions 1, 4 and 7 as resolved |
| T6 | `c0cb486` | These notes. Release date set to 2026-12-12 in `CITATION.cff` and `.zenodo.json` |
| Licence | `887a39d` | `__license__` in `src/cipherrescue/__init__.py` changed from "GPL-3.0" to "Apache-2.0" to match `LICENSE`, `pyproject.toml` and `CITATION.cff`. The README licence section now states that the corpus data files are CC BY 4.0 |
| Review | `0d4e680` | DATASET.md gives `shasum -a 256` for macOS beside `sha256sum` for Linux |
| Review | next two commits | Resume holds alternative and certified rows to evaluate's objective test, allowing only the 5e-10 of nine-place rounding. A solve with an unknown phase stops before its row is written. A new test runs every C3 class through `summary.csv`. DATASET.md separates the target density from the measured one and states that the corpus is plain CC BY 4.0 and not the specification's community SCPR Benchmark Dataset |

The two remaining `0.1.0.dev0` strings are in historical transcripts in
BUILD_NOTES.md (lines 274 and 639) and were left as recorded.

## Checks run

### Full-grid digests

The in-memory generator check (`digests.py`, which encodes every instance
of `DEFAULT_GRID` and hashes the bytes a run writes) on this branch after
the last code change:

```text
py3.13.18 corpus.jsonl 88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2
py3.13.18 corpus.txt   9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34
MATCH
py3.11.18 corpus.jsonl 88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2
py3.11.18 corpus.txt   9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34
MATCH
py3.12.3 corpus.jsonl 88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2
py3.12.3 corpus.txt   9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34
MATCH
```

The same check matched after each of T1, T2 and T3.

### Full run at `c31c769`

```text
$ time python -I -m cipherrescue.stream1.benchmark --full --out full-t3 --git-commit $(git rev-parse HEAD)
Wrote 13500 instances across 675 cells.

real	3m10.903s
user	4m54.219s
sys	0m3.234s
exit=0
$ sha256sum full-t3/corpus.jsonl full-t3/corpus.txt
88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2  full-t3/corpus.jsonl
9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34  full-t3/corpus.txt
```

The manifest had `schema_version` 2, `package_version` "0.1.0", Python
3.13.18, SciPy 1.18.1 and HiGHS 1.12.0. The counts below check the run
against the figures you recorded on main. They are a consistency check, not
results for publication.

| Quantity | This run | Your figures |
| --- | --- | --- |
| Rows, certified, C1 true | 13,500 each | 13,500 each |
| Phase `ilp` / `reduction` | 11,277 / 2,223 | 11,277 / 2,223 |
| Phase `ilp_approx` / `greedy` | 0 / 0 | not stated |
| `c2_review` | 4,385 | 4,385 |
| C3 true | 11,247 | 13,500 − 2,253 |
| `cheaper_alternative` | 2,253 (uniform 1,214, gaussian 1,039, adversarial 0) | 2,253 alternatives, same split |
| `equal_cost_alternative`, error label | 0, 0 | none expected |
| Alternatives with objective below planted cost by more than 1e-9 | 2,253 of 2,253 (smallest margin 0.000375) | all |
| `planted_overlap` on C3 rows | equals the selection size in all 11,247 | not stated |
| `planted_overlap` on alternatives | 0: 1,851, 1: 301, 2: 101 | not stated |

Every `summary.csv` row satisfied: phase counts sum to `count`, and the
three C3 class counts sum to `count − c3_count`. Column totals matched the
row counts above.

### Quality gates at `88daf9b`

Fresh virtual environments built with
`pip install --require-hashes -r requirements-dev.lock` and
`pip install --no-deps -e .`, one per Python. Tools: ruff 0.15.17,
mypy 2.4.1, pytest 9.2.0. The three ran in parallel, which needed four
departures from the listed commands: coverage XML went to a scratch path
rather than `./coverage.xml`, pytest ran with `-p no:cacheprovider`, mypy
had a cache folder per Python, and each smoke run wrote to
`stream1-output/smoke-check-<python>`. The pytest lines show its exit code
and summary line; the full `-v` listing is not pasted. `c0cb486` changed
only `CITATION.cff`, `.zenodo.json` and this file. The licence commit after
it changes `__license__` in `src/cipherrescue/__init__.py`, so the gates
were run again on that working tree (output below the first block).

```text
== python 3.11.18 at 88daf9b
$ ruff check src/ tests/
All checks passed!
exit=0
$ ruff format --check src/ tests/
49 files already formatted
exit=0
$ mypy src/
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 28 source files
exit=0
$ python -m pytest tests/unit/ -v --cov=src/cipherrescue --cov-report=xml
exit=0
======================= 795 passed, 3 xfailed in 13.20s ========================
$ python -m cipherrescue.stream1.benchmark --smoke --out stream1-output/smoke-check
Wrote 6 instances across 3 cells.
exit=0
6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da  stream1-output/smoke-check-3.11/corpus.jsonl
46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030  stream1-output/smoke-check-3.11/corpus.txt

== python 3.12.3 at 88daf9b
$ ruff check src/ tests/
All checks passed!
exit=0
$ ruff format --check src/ tests/
49 files already formatted
exit=0
$ mypy src/
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 28 source files
exit=0
$ python -m pytest tests/unit/ -v --cov=src/cipherrescue --cov-report=xml
exit=0
======================= 795 passed, 3 xfailed in 14.63s ========================
$ python -m cipherrescue.stream1.benchmark --smoke --out stream1-output/smoke-check
Wrote 6 instances across 3 cells.
exit=0
6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da  stream1-output/smoke-check-3.12/corpus.jsonl
46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030  stream1-output/smoke-check-3.12/corpus.txt

== python 3.13.18 at 88daf9b
$ ruff check src/ tests/
All checks passed!
exit=0
$ ruff format --check src/ tests/
49 files already formatted
exit=0
$ mypy src/
pyproject.toml: note: unused section(s): module = ['onnxruntime', 'scipy.optimize._linprog', 'textual', 'textual.*']
Success: no issues found in 28 source files
exit=0
$ python -m pytest tests/unit/ -v --cov=src/cipherrescue --cov-report=xml
exit=0
======================= 795 passed, 3 xfailed in 10.69s ========================
$ python -m cipherrescue.stream1.benchmark --smoke --out stream1-output/smoke-check
Wrote 6 instances across 3 cells.
exit=0
6f50abef5335914429a2717df946a5c97c6df66cd3c1f7a6410b5bc83ea616da  stream1-output/smoke-check-3.13/corpus.jsonl
46640d6517aa9fbc7b8548c6f72779c396366aab691bdb38aca854f479c57030  stream1-output/smoke-check-3.13/corpus.txt
```

Rerun after the licence change, same commands and environments:

```text
== python 3.11.18: ruff check exit=0, ruff format 49 files already formatted exit=0,
   mypy Success: no issues found in 28 source files exit=0,
   pytest 795 passed, 3 xfailed in 12.88s exit=0, smoke exit=0 (digests as above)
== python 3.12.3: same results, pytest 795 passed, 3 xfailed in 14.27s
== python 3.13.18: same results, pytest 795 passed, 3 xfailed in 12.12s
py3.13.18 corpus.jsonl 88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2
py3.13.18 corpus.txt   9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34
MATCH
```

After the review fixes, same commands and environments:

```text
== python 3.11.18: ruff, format (49 files), mypy (28 files) clean;
   800 passed, 3 xfailed in 12.71s; smoke exit=0 (digests as above)
== python 3.12.3: same results, 800 passed, 3 xfailed in 14.21s
== python 3.13.18: same results, 800 passed, 3 xfailed in 10.11s
benchmark.py 98%, _run_files.py 99%, TOTAL 93% (1,885 statements)
py3.12.3 corpus.jsonl 88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2
py3.12.3 corpus.txt   9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34
MATCH
```

A resume of the 13,500-row full run under the stricter checks accepted
every row without solving (14 s) and left `results.jsonl`, `summary.csv`
and both corpus files byte-identical.

The smoke digests match those pinned by
`test_run_writes_the_published_corpus_under_manifest_schema_2`.

Coverage on Python 3.12 for the changed modules, against main (`76e7f2e`,
780 passed, 3 xfailed, TOTAL 93%):

| Module | main | this branch |
| --- | --- | --- |
| `__init__.py` | 100% | 100% |
| `stream1/_run_files.py` | 99% | 99% |
| `stream1/benchmark.py` | 97% | 97% |
| TOTAL | 93% (1,860 statements) | 93% (1,882 statements) |

```text
src/cipherrescue/__init__.py                     3      0   100%
src/cipherrescue/stream1/__init__.py             2      0   100%
src/cipherrescue/stream1/_run_files.py         120      1    99%   84
src/cipherrescue/stream1/benchmark.py          199      5    97%   153-154, 425-426, 430
src/cipherrescue/stream1/generator.py          118      3    97%   365, 442, 451
src/cipherrescue/stream1/grid.py                 3      0   100%
src/cipherrescue/stream1/parametric.py         209      1    99%   127
src/cipherrescue/stream1/serialization.py      153      3    98%   44, 49, 91
TOTAL                                         1882    130    93%
```

### Citation metadata

```text
$ cffconvert --validate -i CITATION.cff
Citation metadata are valid according to schema version 1.2.0.
exit=0
```

cffconvert 2.0.0 was installed in a scratch environment for this check
only; it is not a project dependency. `.zenodo.json` was checked against
Zenodo's legacy deposit schema from the zenodo/zenodo repository (0
errors, with `version` left out because that schema file does not list it)
and field by field against `CITATION.cff`: title, version, date, creator
name, affiliation and ORCID, licence and keywords all match. It contains no
DOI.

### Specification

pdflatex, bibtex and latexmk are not installed, so the edited `.tex` was not
compiled. The new lines were checked for balanced braces and `$`
delimiters, every macro they use is defined, and `thm:lpduality` resolves
through the `thm` label prefix of the `theorem` tcolorbox environment.

## Not verified

- The specification was not compiled, because pdflatex is not installed.
- Corpus digests on macOS. Windows matched after the merge (see Release
  record).
- Zenodo's handling of `.zenodo.json`. The schema check above used the
  legacy schema file, not the live service.
- The deposit folder `stream1-output/release-v0.1.0/` is produced after
  this commit, from a clean clone of the final commit, so its run output is
  not recorded in this file.

## Open questions

1. Resume refuses a row whose engine-reported objective differs from the
   cost recomputed from the instance by more than 2e-9. A run containing
   such a genuine row could not be resumed. It did not occur in the
   13,500 rows of the full run or in a separate 1,350-row check on each
   Python.
2. DATASET.md states the LP-gap limit in terms of the gadget's designed gap
   of 0.1, which exists only in the 118 gadget cells. DESIGN.md's
   measurements show AND pairs also open a gap in some adversarial cells
   without a gadget, so "exceeds uniform only where a gadget exists" would
   not hold for the total gap.
3. Open decisions 2, 3, 5, 6, 8, 9, 10 and 11 in BUILD_NOTES.md remain open.
   The review also asked for a lock against two processes resuming one
   folder. The runner assumes a single writer (DESIGN.md), and a lock that
   works on Windows and POSIX was left for a later change.
4. The software archive and the data set are separate Zenodo records. The
   GitHub integration, if enabled, archives the code using `.zenodo.json`
   (Apache 2.0). The corpus files go in a separate upload under CC BY 4.0.
5. The specification gives its community SCPR Benchmark Dataset "CC-BY-4.0
   with additional terms". Section 2(a)(5)(C) of CC BY 4.0 bars anyone
   passing the material on from imposing further terms, and a licence with
   extra restrictions is no longer plain CC BY 4.0. That wording needs a
   decision, ideally with your institution's guidance, before that dataset
   exists. It does not affect this corpus.

## Checklist (completed)

Steps 1 to 5 and 7 were completed on 12 December 2026 (see Release
record), and step 8 is the follow-up that records the DOI. Step 6, the
optional software record, was not done: the repository has no GitHub
release. The list is kept as a record. Do not repeat the upload: a second
one would create a second Zenodo record with a different DOI. A later
corpus release should use "New version" on the existing Zenodo record.

1. Fetch the branch from the bundle you downloaded:

   ```powershell
   git fetch $HOME\Downloads\<bundle file> release/stream1-v0.1.0:release/stream1-v0.1.0
   git switch release/stream1-v0.1.0
   .\.venv\Scripts\python.exe -m pip install --no-deps -e .
   ```

2. Check the corpus digests on Windows. Both must equal the digests above
   (Get-FileHash prints them in upper case):

   ```powershell
   .\.venv\Scripts\python.exe -m cipherrescue.stream1.benchmark --full --out stream1-output/win-check --git-commit (git rev-parse HEAD)
   Get-FileHash stream1-output/win-check/corpus.jsonl, stream1-output/win-check/corpus.txt -Algorithm SHA256
   ```

3. If you merge on a day other than 2026-12-12, change `date-released` in
   `CITATION.cff` and `publication_date` in `.zenodo.json` to that date on
   this branch first, and commit.

4. Push the branch, open a pull request on GitHub, wait for CI and merge:

   ```powershell
   git push -u origin release/stream1-v0.1.0
   ```

5. Tag the merged commit on main and push the tag:

   ```powershell
   git switch main
   git pull --ff-only origin main
   git tag -a v0.1.0 -m "CipherRescue 0.1.0: Stream 1 synthetic corpus"
   git push origin v0.1.0
   ```

6. Software record (optional). If the Zenodo GitHub integration is enabled
   for the repository, publish a GitHub release from tag `v0.1.0`; Zenodo
   archives it with the metadata in `.zenodo.json`.

7. Data record. Once step 2 matches, start a new upload on zenodo.org and
   attach
   `stream1-output/win-check/corpus.jsonl`,
   `stream1-output/win-check/corpus.txt` and `docs/stream1/DATASET.md`.
   Set resource type Dataset, title "CipherRescue Stream 1 Synthetic SCPR
   Corpus", creator Babatunde, Abiola Tolulope (ORCID
   0000-0001-7186-1092, Coventry University), version 0.1.0, licence
   CC BY 4.0, and a related identifier pointing to
   `https://github.com/ToluPeazy/CipherRescue/tree/v0.1.0`. Use the first
   section of DATASET.md as the description. Let Zenodo assign the DOI.

8. After publication, add the DOI to the corpus reference in
   `CITATION.cff` and to the citation in DATASET.md in a follow-up commit.
