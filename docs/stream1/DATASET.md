# CipherRescue Stream 1 Synthetic SCPR Corpus, version 0.1.0

This file describes the corpus for someone who has downloaded the deposit
and has not seen the CipherRescue repository. The design document,
[DESIGN.md](DESIGN.md), gives the full construction and the reasons behind
it.

## What the corpus is

The corpus holds 13,500 synthetic instances of the set covering problem with
reasons (SCPR). Each instance has a planted diagnosis recorded as its ground
truth. An instance lists abstract signals, candidate reasons with costs, and
covering pairs. A pair `(A, R)` says that the signals in `A` are explained
when every reason in `R` is selected together (AND semantics). A diagnosis is
a set of reasons that covers every signal.

The instances are abstract. They contain no device data, no disk images, no
measurements, no logs and no credentials. Signals are named S01 to S50 with
the placeholder text "Synthetic FDE observation n". Reasons F01 to F35 carry
the names of full-disk-encryption failure modes from the CipherRescue
specification, such as "Corrupted encryption header". Those names are labels
only. Costs, densities and the choice of planted modes say nothing about how
often a failure mode occurs or how likely it is.

The planted diagnosis is feasible, and each of its members is needed within
it. In uniform and Gaussian cells a cheaper cover may exist, so the plant is
a known diagnosis rather than a guaranteed optimum. In adversarial cells the
construction makes the plant the unique optimum.

## Grid

The corpus is the Cartesian product of five parameters, with 20 instances in
each of 675 cells, for 13,500 instances.

| Parameter | Field | Levels |
| --- | --- | --- |
| Signals, n | `signal_count` | 5, 10, 20, 35, 50 |
| Reasons, r | `reason_count` | 7, 14, 21, 28, 35 |
| Density, d | `density` | 0.1, 0.35, 0.6 |
| Cost family | `distribution` | adversarial, gaussian, uniform |
| Planted modes, k | `modes` | 1, 2, 3 |
| Instances per cell | `instances` | 20 |
| Master seed | `seed` | 42 |

Cells are numbered C0000 to C0674 in the order of the loops above, with n
outermost and k innermost, and the cost families in the order shown. Both
files store records in that cell order, then by instance index 0 to 19.
Record number m (counting from 0) is cell `m // 20`, index `m % 20`. The
cell number is not stored in the record; the `cell` object gives its
coordinates.

Density counts each signal–reason incidence of the instance once and measures
the share of possible incidences beyond one per signal:
`D = (I − n) / (n × (r − 1))`. The `density` stored in each record's `cell`
object is the target level, not this measured value. The generator adds
`d × n × (r − 1)` extra incidences rounded to a whole number (halves round
up), so the measured D can differ from the target by up to
`0.5 / (n × (r − 1))`, at most 1/60 on this grid. For example, n = 5,
r = 14 and d = 0.35 give 22.75, rounded to 23 extra incidences, and a
measured D of 23/65 ≈ 0.353846. The same D means more extra incidences per
signal at larger r, so compare densities within one r. Uniform costs are
drawn on [0.5, 2]. Gaussian costs have mean 1.25 and standard deviation 0.3,
floored at 0.000001. Adversarial cells give every planted reason cost 1.0
and add greedy traps, fillers and, where the cell allows, an odd-cycle
gadget. [DESIGN.md](DESIGN.md) gives the construction of each family.

## Files

| File | Format | Size (bytes) | SHA-256 |
| --- | --- | --- | --- |
| `corpus.jsonl` | JSON Lines, UTF-8, LF | 49,075,578 | `88e72a4b53ab7010b4d428aa5c81633b67c982d0b163ad0537382ddc9c47bad2` |
| `corpus.txt` | SCPR text, UTF-8, LF | 40,708,892 | `9e3f7763efc77366a2a1c29f41e99055eb7c1aa4fcc56b5653a68c73154b1f34` |

Both files hold the same 13,500 instances in the same order. Each is
canonical: a reader can reject any record that differs from the encoding of
the instance it describes.

### `corpus.jsonl`

One JSON object per line, each followed by LF. Keys are sorted, IDs are
sorted, and costs and density carry six decimal places.

| Key | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Record format version, 1 |
| `generator_version` | integer | Generator revision, 2 |
| `cell` | object | `signal_count`, `reason_count`, `density`, `distribution`, `modes`, `instances` (20) and `seed` (42) |
| `index` | integer | Instance number within the cell, 0 to 19 |
| `derived_seed` | integer | Unsigned 64-bit seed of this instance (see below). Read it as an integer; a binary64 float can lose digits |
| `ground_truth` | array of strings | Planted reason IDs, k of F01 to F07 |
| `signals` | array of `[id, description]` | Signals S01 to Sn |
| `reasons` | array of `[id, description, cost]` | Reasons F01 to Fr with costs |
| `pairs` | array of `[[signal IDs], [reason IDs]]` | Covering pairs, sorted by signal list and then reason list. A reason list with two or more IDs is a conjunction |

F01 to F07 are base failure modes. F08 to F28 label the 21 two-way
combinations of the base modes and F29 to F35 label cyclic triples. Each is
a single reason in the optimisation. Planted diagnoses use only F01 to F07.

### `corpus.txt`

A stream of text records, one per instance:

```text
SCPR 1
META <JSON object of metadata including ground truth>
S <id> <description>
R <id> <cost> <description>
P <signal IDs> | <reason IDs>
END
```

META holds the six fields of the JSON record other than `signals`, `reasons`
and `pairs`. Descriptions are JSON strings and ID lists are space-separated.
Each P line is one pair and keeps its conjunction. The
[Archive section of DESIGN.md](DESIGN.md#archive) defines the grammar,
ordering and the limits the reference loaders enforce.

## Provenance and regeneration

The files were produced by the CipherRescue repository at tag `v0.1.0`,
generator version 2, master seed 42. Each instance's seed is the first eight
bytes, read as an unsigned big-endian integer, of the SHA-256 digest of this
ASCII string, with no spaces and no trailing newline:

```text
seed|signal_count|reason_count|density|distribution|modes|index
```

Integers are written in decimal and the density with exactly six fractional
digits, for example `42|5|7|0.100000|adversarial|3|0`. The instance count is
not part of the string. A `random.Random(derived_seed)` supplies the draws;
[DESIGN.md](DESIGN.md#reproduction-and-api) lists their order.

To regenerate both files from the tagged commit on Linux or macOS:

```bash
git clone https://github.com/ToluPeazy/CipherRescue.git
cd CipherRescue
git checkout v0.1.0
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m cipherrescue.stream1.benchmark --full --out stream1-output/full --git-commit "$(git rev-parse HEAD)"
```

Then check the digests. On Linux:

```bash
sha256sum stream1-output/full/corpus.jsonl stream1-output/full/corpus.txt
```

On macOS, which has no `sha256sum` by default:

```bash
shasum -a 256 stream1-output/full/corpus.jsonl stream1-output/full/corpus.txt
```

The command also solves every instance and writes `results.jsonl`,
`summary.csv` and `manifest.json`. Those files are not part of the deposit
and are not published results. The run takes a few minutes on one core.

The corpus bytes were reproduced on Linux with Python 3.11.18, 3.12.3 and
3.13.18. The generator and the encoders use only the Python standard library,
so the SciPy and NumPy versions affect the solver output but not the corpus.

## Known limits

- The three smoke-test cells in the repository are research cells C0002,
  C0178 and C0345 with two instances each. Their instances repeat the first
  two instances of those cells, so smoke runs are not independent samples.
- The odd-cycle gadget gives the adversarial family a designed LP gap of 0.1
  only in the 118 of 225 adversarial cells that have a gadget, and never
  when k = 1. In the other adversarial cells the designed gap is zero. Any
  further gap comes from the LP relaxation of AND pairs, which affects the
  uniform and Gaussian families as well. [DESIGN.md](DESIGN.md) gives the
  measurements.
- Costs are synthetic draws or construction constants. They are not
  calibrated against any real repair effort or failure frequency.
- Two limits of the CipherRescue solver are pinned by strict expected-failure
  tests rather than fixed: a reduction that leaves a forced reason inside a
  remaining AND pair and falls back, and a greedy fallback that credits an
  AND pair once any one of its reasons is selected. No instance in this
  corpus reaches either, because no pair other than a planted reason's own
  pair names a planted reason. A third pinned limit, the low-level ILP
  rounding its objective to an integer, is worked around by recomputing
  costs. These limits concern the solver, not the corpus files.

## Licence

The data files `corpus.jsonl` and `corpus.txt` are released under the
Creative Commons Attribution 4.0 International licence (CC BY 4.0), with no
additional terms. The CipherRescue code that generates them is released
under the Apache License 2.0.

This synthetic corpus is not the "SCPR Benchmark Dataset" in the Licensing
Strategy section of the CipherRescue specification. That planned dataset is
built from anonymised feature vectors contributed by recovery sessions, and
the specification gives it additional terms. This corpus contains no
recovery-session data.

## How to cite

Babatunde, Abiola Tolulope (2026). *CipherRescue Stream 1 Synthetic SCPR
Corpus*, version 0.1.0 [Data set]. Zenodo.
https://doi.org/10.5281/zenodo.25109889

The copy of this file inside the Zenodo deposit was written before the DOI
was assigned, so its citation ends "DOI assigned on deposit" instead.

ORCID: [0000-0001-7186-1092](https://orcid.org/0000-0001-7186-1092).
