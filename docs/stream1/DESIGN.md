# Stream 1 synthetic SCPR corpus

This design covers the local parameter sweep in
[specification v10](../spec/CipherRescue_Comprehensive_Specification_v10.tex),
lines 1461–1514. It is a plan for generating and checking instances. It makes
no claim about experimental performance or publication.

## Scope and grid

Lines 1466–1476 ask for a known diagnosis. The generator plants a feasible
diagnosis and records it separately from the cost minimisation problem. These
are structural SCPR instances. They represent neither hardware readings nor
reconstructed device images. The curated `generate_fde_corpus` remains the
separate domain-oriented set. The weighted knowledge base and physical profile
simulation described on lines 521–530 are outside this sweep.

The table on lines 540–551 supplies the reason vocabulary. In ID order,
F01–F07 mean corrupted encryption header, damaged MBR/GPT, corrupted pre-boot
authentication, physical sector degradation, key material loss, filesystem
corruption and incomplete encryption. F08–F28 label the 21 two-way
combinations of the base IDs in lexicographic order. F29–F35 label cyclic
triples of consecutive base IDs starting at F01 through F07 respectively,
wrapping F07 back to F01. Each ID is a *single* optimisation variable.
A pair requiring multiple IDs is a separate concept and requires their
conjunction. Planted diagnoses use only the base modes F01–F07. The
composite labels F08–F35 appear only as distractors, so "k planted modes"
always means k distinct base modes.

The proposed levels sample each specified range, including both endpoints.

| Spec line | Parameter | Default levels |
| --- | --- | --- |
| 1506 | Signals, n | 5, 10, 20, 35, 50 |
| 1507 | Reasons, r | 7, 14, 21, 28, 35 |
| 1508 | Density, d | 0.1, 0.35, 0.6 |
| 1509 | Costs | uniform, gaussian, adversarial |
| 1510 | Planted modes, k | 1, 2, 3 |
| 1511 | Instances per cell | 20 |

The Cartesian product has 5 × 5 × 3 × 3 × 3 = **675 cells** and **13,500
instances**. Smaller sample counts are for development and smoke checks only.

For capacity planning, the full grid with generator version 2 and a zero MIP
gap was measured on one core of a 4-core 2.3 GHz Xeon (Linux, Python 3.12,
SciPy 1.18.1, HiGHS 1.12.0). Generation and encoding of all 13,500 instances
took 14.8 s. Two solves per cell (1,350 in total) give a projected solve
time of about 200 s, and about 245 s if every instance took its cell's
sampled maximum. Including the journal, the whole run comes to about
3.6 minutes, and up to about 4.4 minutes. Solving is about 92% of that. The
slowest sampled instance took 557 ms (C0536: n = 35, r = 35, d = 0.6,
Gaussian, k = 3). Adversarial cells averaged 9 ms. The ILP has no time
limit, so two samples per cell cannot bound the tail. Each journal row is
synced to disk, which adds about 2 s here. A slow-sync filesystem adds about
2 minutes per 10 ms of sync time. Disk use is about 91 MiB:

| File | Size |
| --- | --- |
| `corpus.jsonl` | 46.80 MiB (exact) |
| `corpus.txt` | 38.82 MiB (exact) |
| `results.jsonl` | about 5.5 MiB (at most 6.1 MiB) |
| `summary.csv` | about 43 KB |
| `manifest.json`, `.gitignore` | under 1 KB |

These figures are planning estimates from sampled solves. They exclude
logs and filesystem overhead and are independent of the web generator
target on line 1821. The CLI prints nothing until it finishes. Progress can
be followed by counting lines in `results.jsonl`.

## Reproduction and API

`stream1/grid.py` is the single source of levels. `DEFAULT_GRID` and
`SMOKE_GRID` are tuples of cells. The smoke subset uses these coordinates
with two instances each and master seed 42. It is not independent of the
research grid. The three cells are research cells C0002, C0178 and C0345,
and since the seed ignores the replicate count, their two smoke instances
are identical to those cells' first two replicates.

| n | r | d | Distribution | k |
| --- | --- | --- | --- | --- |
| 5 | 7 | 0.1 | adversarial | 3 |
| 10 | 14 | 0.35 | uniform | 2 |
| 20 | 21 | 0.6 | gaussian | 1 |

`stream1/parametric.py` exposes
`Cell(signal_count, reason_count, density, distribution, modes, instances=20, seed=42)`,
`generate_cell(cell)`, `density(instance)` and `GENERATOR_VERSION`.
Each `Sample(cell, index, derived_seed, generator_version, ground_truth, instance)`
holds a zero-based index, a frozen set of planted reasons and an
`SCPRInstance`. The cell accepts the specified ranges above, with densities
at up to six decimal places, an unsigned 64-bit master seed and 1–1,000
replicates. The upper limit bounds the work of a single request. The lower
limit accommodates smoke checks without changing the research grid.

Generator version 2 derives seeds exactly as version 1 did:
`derive_seed(cell, index)` reads the first eight
bytes of a SHA-256 digest as an unsigned big-endian integer. Hash this ASCII
sequence with no whitespace or trailing newline, replacing each field by
its value, using decimal integers and exactly six fractional digits for d.

```text
seed|signal_count|reason_count|density|distribution|modes|index
```

The count of replicates is deliberately excluded. Expanding a cell preserves
the earlier instances, apart from that count in the metadata. A local
`Random(derived_seed)` supplies only `random()` draws. The algorithm uses
Fisher–Yates shuffling and a Marsaglia polar transform with decimal arithmetic
for Gaussian draws. That arithmetic runs in a fully specified decimal context,
so it does not depend on the process-wide `decimal.DefaultContext`. Stable
input order keeps hash randomisation out of the draw sequence. The draws come
in a fixed order:
1. Shuffle the base modes F01–F07 and plant the first k.
2. Shuffle the remaining base modes together with F08 onward to order the
   distractors.
3. Shuffle the signals.
4. Uniform and Gaussian cells draw one cost per reason, planted reasons
   first, then spend the budget.
5. Adversarial cells shuffle the filler incidences, then, only when every
   filler covers every signal, the conjunction candidates.

Generator and archive schema versions evolve independently. Version 2
replaced version 1 when planting was restricted to base modes and the
adversarial family was rebuilt. Version 1 archives are rejected, not
converted.

## Density and construction

Line 1508 names a density without specifying how to count conjunctions. For a
pair `(A_i, R_i)`, count every signal–reason incidence in the Cartesian product
`A_i × R_i` once across the entire instance. Define

```text
I = |union_i (A_i × R_i)|
D = (I − n) / (n × (r − 1))
```

This measures the fraction of possible **additional** incidences after one
mandatory incidence per signal. For a feasible instance with nonempty reason
sets, the raw fraction `I/(n × r)` cannot be below `1/r`. At seven reasons it
cannot reach 0.1. The normalisation puts every cell on the same 0.1–0.6 range,
and the raw fraction is `(1 + (r − 1) × D) / r`. It is not a common ambiguity
scale across r. The same D means about `(r − 1) × D` extra incidences per
signal: 0.6 at r = 7 and d = 0.1, but 20.4 at r = 35 and d = 0.6. Both
factors of an AND count, although neither alone covers the signal. Compare
densities within one r, or report extra incidences per signal alongside D.
D describes structural overlap only. The same incidences can have very
different meanings depending on which reasons have to act together.

Shuffle the n signals and allocate them in rotation to k distinct randomly
ordered planted reasons, so block j is `signals[j::k]`. Encode each block as
one pair with a singleton reason set.
This makes the plant feasible and each of its members necessary *within*
that explanation. Add `round_half_up(d × n × (r − 1))` distinct incidences on
distractors. The budget always fits because `0.6 × (r − 1) ≤ r − k` on this
grid. In uniform and Gaussian cells, shuffle the available incidences on the
distractors and take a prefix to fill the budget. Where a signal receives
at least two such incidences, the first two form an AND. Others stay
singleton. Merge rows with the same reason set across signals. Each
operation preserves the exact incidence count. Some reasons can remain
unused in sparse cells. Adversarial cells spend the same budget with the
construction described under Costs and ambiguity.

No pair other than a planted reason's own block pair names a planted
reason, in any family. Besides keeping the plant irredundant, this avoids a
limitation of the existing reduction: an essential reason removed from the
reduced variable list can still occur in a residual conjunction, which
triggers a fallback. In this construction only a planted pair can be
essential, and its reason occurs in that pair alone. The adversarial
fillers follow the same rule and join conjunctions with distractors only.
The corpus therefore cannot measure that failure pattern. The harness
checks the engine's recomputed solution cost because the low-level ILP
result rounds its objective to an integer. Neither of these two solver
behaviours is changed here. The only solver change is the MIP gap described
under Harness.

The absolute tolerance is `0.5 / (n × (r − 1))`, at most 1/60 on the grid.
For example, at n = 5, r = 7 and d = 0.35, there are 11 extra incidences and
D = 11/30. This is the nearest representable level, with ties rounded up.

## Costs and ambiguity

Line 1509 supplies the families. These parameters are design choices. Draw
independent uniform costs on [0.5, 2] or Gaussian costs of mean 1.25 and
standard deviation 0.3. Round to six fractional digits, flooring Gaussian
costs at 0.000001. The floor censors the lower tail, so the stored values
do not follow an exact continuous normal law.

Lines 1695–1696 define the adversarial family as costs "calibrated to
maximise greedy's approximation ratio". Generator version 2 builds it so
that the plant is the unique optimum, greedy pays well above it and, where
the cell allows, the LP relaxation sits strictly below it. Every planted
reason costs 1.0, so the planted cost is k. The other reasons play three
roles, spent from the same incidence budget B in this order.

1. **Odd-cycle gadget** (only when k ≥ 2). Take the smallest block with at
   least three signals, lowest index on ties. Use it when B ≥ 2 × |block|
   and, after the gadget's three reasons, at least one cheap reason remains
   for every other block that has room for a trap. Split the block into
   thirds X, Y and Z. Three reasons at 0.6 cover X∪Y, Y∪Z and Z∪X. Any
   integer cover of the block without its planted reason needs two of them
   (1.2 > 1.0). The LP can set all three to 1/2 for 0.9, so that block
   alone gives δ ≥ 0.1.
2. **Greedy traps** in every other block. The block's first signal is a
   witness that no cheap reason covers, so the plant is forced. The other
   signals receive a round-robin share of the remaining budget, split into
   singleton traps. The sizes m_j maximise Σ m_j / rem_(j−1), where rem is
   the number of the block's signals not yet covered. The optimisation is
   exact over rationals, with ties going to the lexicographically smallest
   sizes. Each trap costs 0.99 × m_j / rem_(j−1), rounded half up to six
   places. Greedy, which ranks by cost per newly covered signal, therefore
   buys every trap before the plant. It still has to buy the plant for the
   witness.
3. **Fillers** at 2k absorb the rest of the budget exactly. They take
   singleton incidences first. Once every filler covers every signal, they
   form conjunctions of one cheap distractor with a reserved filler. Planted
   reasons never join these conjunctions.

A cover that omits a planted reason must buy a filler (2k > k) or two
gadget reasons (1.2 > 1.0). Cheap reasons never cover a witness, and no
pair joins two cheap reasons. The plant is therefore the unique optimum.
Tests check this by enumeration for r = 7 and by a structural check
elsewhere. A cell with k = 1 never gets a gadget. Its single block keeps its
witness and all the traps, because a gadget would cap its greedy ratio at
1.2. When the cheap reasons cannot give every trap block a trap, traps take
priority over the gadget, for the same reason.

On `DEFAULT_GRID`, 118 of the 225 adversarial cells have a gadget and 107 do
not. The 107 are all 75 cells with k = 1, plus 32 cells with k ≥ 2. In those
32, the blocks are too small, the budget is too low, or trap priority
applies. Trap priority removes the gadget from ten cells with r = 7 and
k = 3.

Most of the adversarial LP gap does not come from the gadget. The engine
relaxes an AND pair as `t ≤ min(y_a, y_b)`. The reserved filler also covers
every signal on its own, and it sits in every dense-cell conjunction. A
signal covered by m such conjunctions can therefore be paid for with
`y = 1/(m + 1)` of that filler, and the LP reuses the same fraction m + 1
times. Review diagnostics on two samples per cell found the following.

- With the AND pairs removed, the gap is exactly 0.1 in every gadget sample
  and 0 in every other adversarial sample. The gadget works as designed.
- With them, AND pairs opened part of the gap in 109 of 450 adversarial
  samples: none at d = 0.1, 33 at d = 0.35 and 76 at d = 0.6. This happens
  in k = 1 cells too, which have no gadget.
- In gadget cells the conjunctions account for about 0.26 of a mean gap of
  0.36.
- The LP bound can fall to about a quarter of the optimum. At n = 35, r = 35,
  d = 0.6 and k = 1 it is 0.256 against 1.0, and at n = 50, r = 35,
  d = 0.6 and k = 3 it is 0.80 against 3.0.

This is a genuine integrality gap of the engine's AND formulation, not a
defect, and C2 flags every such row for review. Uniform and Gaussian AND
pairs show the same weakness to a lesser degree. Analyses that attribute δ
to the gadget should therefore also report a gadget-only gap: the LP with
AND pairs removed, which is 0.1 per gadget. These figures describe the
construction, measured on generated samples with two solves per cell. They
are not benchmark results.

## Per-instance checks

**C1 (lines 1481–1482).** Recompute the union of `A_i` for which the entire
`R_i` is contained in the returned set. It must cover the universe. The
single-column set-cover formulation on lines 571–578 is insufficient for this
check. Flattening an AND into alternatives would accept incomplete diagnoses.

**C2 (lines 1483–1486).** Record the signed difference
`δ = returned objective − LP lower bound`. For an exact solution this is
`z_ILP − z_LP`, the sign lines 604 and 1484 have used since edits E1 and E2.
This choice agrees with `SCPRSolution.duality_gap` and the upper-minus-lower
convention on line 939.
LP strong duality on lines 590–595 equates the primal and dual *LP* optima.
A feasible integer solution attaining that bound certifies tightness. A
positive gap can coexist with an exact integer optimum and merits review. A
materially negative gap signals an inconsistent bound or answer.

The engine solves the relaxation on the original instance. It may substitute
a zero lower bound if the LP fails. Since every generated cost is positive
and the universe is nonempty, a zero bound deserves investigation. The
engine does not expose a separate LP success flag. The gap for a fallback
is a comparison with its candidate cost, never a proven integrality gap.

**C3 (lines 1487–1489).** Measure exact set equality with the plant. A
strict superset always costs more because every cost is positive. Classify
a different valid cover as `cheaper_alternative` when its cost is below the
planted cost by more than 1e-9, and as `equal_cost_alternative` when the two
are within 1e-9. The comparison uses the cover's cost recomputed from the
instance, which a valid answer's objective matches within 1e-9, so resume
can recheck the label exactly. For any other disagreement record
`solver or engine error`. Each row also records `planted_overlap`, the number
of planted reasons the returned cover shares with the plant, so a partial
overlap is visible. In the adversarial family
the plant is the unique optimum, so any disagreement there from an exact
phase is an engine error. The planted cover itself
witnesses that a more expensive answer cannot be optimal. For an uncertified
phase this label records a failed diagnostic check and does not establish a
defect in an exact solver. A cheaper alternative by itself proves neither
uniqueness nor optimality.

## Archive

The local library and CLI implement the Stream 1 limits. The larger public
generator, web service, custom costs and hosting on lines 1785–1826 are
separate work. The two supported exports use UTF-8 with LF line endings and
require no executable object deserialisation. The optional Python-specific
export on lines 1815–1819 and 1836–1837 is intentionally omitted.

The reason-per-row schema on lines 1843–1846 loses AND semantics. For
example, a pair covering S01 only when F01 and F02 occur together cannot be
replaced by two lines that independently entail S01. The following versioned
text grammar preserves whole pairs and the metadata needed to reconstruct
the instance. It retains plain text as the portable archive called for on
lines 1835–1840.

`stream1/serialization.py` provides `dumps_json(sample)`, `loads_json(data)`,
`dumps_text(sample)` and `loads_text(data)`. A JSON Lines archive contains
one object per sample. Schema version 1 uses these fields.

| Key | Value |
| --- | --- |
| `schema_version` | Integer 1 |
| `generator_version` | Integer generator revision, currently 2. Readers accept only the current revision |
| `cell` | Object with all seven fields of the cell, including the master seed |
| `index`, `derived_seed` | Nonnegative integers, with the latter stored losslessly as an unsigned 64-bit value |
| `ground_truth` | Array of planted reason IDs |
| `signals` | Array of `[id, description]` |
| `reasons` | Array of `[id, description, cost]` |
| `pairs` | Array of `[[signal IDs], [reason IDs]]` |

Use sorted object keys and sorted IDs (S01–S50 and F01–F35, up to each
cell's size). Sort pairs lexicographically by the list of signal IDs, then
by the list of reason IDs. Store costs and density with six decimal places.
Both quantities are JSON numbers. Readers should use integer arithmetic
for seeds, since a binary64 number can lose precision. Solver evidence
weights are absent from generated reasons.

The corresponding text stream concatenates records of this form. Angle
brackets denote fields, and each list of IDs is space-separated. Descriptions
are JSON strings, so embedded punctuation and spaces are unambiguous.

```text
SCPR 1
META <JSON object of metadata including ground truth>
S <id> <description>
R <id> <cost> <description>
P <signal IDs> | <reason IDs>
END
```

META contains the six JSON fields other than `signals`, `reasons` and
`pairs`, including both version numbers. Repeat S, R and P rows for each
signal, reason and pair respectively. Each P row represents a single
conjunction. A reader can reconstruct the instance
without rerunning the generator. Append an LF after each `dumps_json` string.
`dumps_text` already includes its final LF. Both loaders take one record
at a time, with a limit of 131,072 characters, and reject malformed records
with `ValueError`. They also reject any record that is not byte-identical to
the canonical encoding of the sample it describes. `loads_json` takes a line
without its LF. `loads_text` takes a block including the LF after `END`.
The largest generated records are 11,146 characters (JSON) and 8,479
(text).

## Harness

Use `python -m cipherrescue.stream1.benchmark --out DIR --smoke` for
development. The full grid needs `--full` instead. Exactly one of the two is
required, so omitting a flag cannot start a 13,500-instance run. Only the
researcher initiates the full run. A fresh directory is the default. Use
`--resume` for a matching interrupted run or `--overwrite` to explicitly
replace its managed output. Overwrite proceeds only when the folder is empty
or its `manifest.json` (at most 16 KiB) parses as a Stream 1 manifest with
exactly the keys and `schema_version` this code writes. Otherwise it stops
before deleting anything. A run manifest binds the grid hash to package,
source revision, Python, SciPy, HiGHS, solver options and platform
information. Instance records include identity, phase, wall time and the
checks above. The CSV aggregates each cell separately. Timing fields are
observations and cannot be byte-reproducible. Timings and gaps can use
nine decimal places to preserve small differences.

For a wheel without a source checkout, supply its source revision with
`--git-commit` followed by a full 40- or 64-digit lowercase hexadecimal
commit ID. When a checkout is readable the supplied revision must match
HEAD. A linked worktree, where `.git` is a file, counts as unreadable: the
recorded revision is then null, or any well-formed revision given with
`--git-commit` is accepted unchecked. The revision names a commit only, so
uncommitted changes in the working tree are not detected. Resume needs the
same environment, because the manifest records Python, SciPy and HiGHS
versions. SciPy is 1.17.1 under Python 3.11 and 1.18.1 under 3.12 and 3.13
with the current lockfile. Unavailable version information is null. The platform identifier
uses `sys.platform` and contains no host name.

`evaluate(solution, ground_truth)` returns the checks for a single solution.
Use an absolute tolerance of 1e-9 for gaps and cost comparisons. To count
toward the certified-optimal rate, a solution must come from an exact phase
(`reduction` or `ilp`), cover the universe, report the correct cost, cost no
more than the planted explanation and respect a nonnegative LP bound.
A positive gap gets a review flag even for a certified integer solution.
A zero LP bound, an excessive negative gap or an uncertified phase also
merits review.
Neither `greedy` nor `ilp_approx` earns certification, even at zero gap.
The rate denominator includes fallback rows. A non-finite objective, LP
bound or gap is stored as null. Such a row is never certified and always
gets a review flag.

The engine's ILP now runs with a HiGHS relative MIP gap of 0
(`scpr.lp_solver.MIP_OPTIONS`, recorded as `solver_options` in the
manifest). The default of 1e-4 let a near-tie cover above the optimum be
reported as optimal. SciPy's `linprog` does not expose HiGHS's absolute gap
or its feasibility tolerance without a warning, so both keep their 1e-6
defaults. With costs at six decimal places, an exact phase can still return
a cover one cost unit (1e-6) above the optimum. Review stress tests produced
this, but it was never seen in grid samples. Such a row has a gap above
1e-9, so it gets a review flag and does not count toward spec C2.

| File | Contents |
| --- | --- |
| `corpus.jsonl`, `corpus.txt` | Same generated samples in the two archive formats |
| `manifest.json` | `schema_version`, `generator_version`, `package_version`, `git_commit`, `python_version`, `scipy_version`, `highs_version`, `solver_options`, `platform`, `grid_hash`, `smoke`, `cells`, `instances` |
| `.gitignore` | The single line `*`, so a run folder inside a checkout stays untracked |
| `results.jsonl` | `cell_id`, `instance_id`, `index`, `derived_seed`, `wall_seconds`, `phase`, `selected`, `planted_overlap`, `objective`, `lp_lower_bound`, `planted_cost`, `c1`, `delta`, `c2_review`, `certified`, `c3`, `c3_classification`, `row_hash` |
| `summary.csv` | `cell_id`, cell fields, `count`, `c1_count`, `c2_review_count`, `c3_count`, `certified_count`, `certified_rate`, `phase_reduction_count`, `phase_ilp_count`, `phase_ilp_approx_count`, `phase_greedy_count`, `c3_cheaper_count`, `c3_equal_cost_count`, `c3_error_count` |

The manifest's `schema_version` is 2. It versions the manifest and results
format and is separate from the corpus record schema, which stays 1. Version
1 run folders, written before `solver_options`, `planted_overlap` and the
split C3 labels, cannot be resumed: resume stops and asks for a fresh run
folder. `c1`, `c2_review`, `certified` and `c3` are booleans. The C3
classification is null on agreement and otherwise one of
`cheaper_alternative`, `equal_cost_alternative` or `solver or engine error`.
`planted_overlap` is an integer. Selected reasons are sorted IDs. The cell
counts sum the corresponding flags, phases and classifications, and the
certified rate divides the certified count by the number of recorded
instances in that cell. The phase counts add up to `count`, and the three
classification counts add up to `count` minus `c3_count`.

The grid hash is SHA-256 in hexadecimal over the ordered grid tuple
represented as a compact JSON array of cell objects with sorted keys, six
decimal places, UTF-8 encoding and no trailing newline. Within that grid,
`C0000` identifies the first cell and `C0000-0000` its first instance.
Interpret both zero-based ordinals together with the grid hash.
The result checksum `row_hash` uses the same digest and encoding for the
row object without the checksum itself, with nine decimal places. This
helps detect accidental corruption. Neither hash authenticates its input.

Use a single writer and a trusted local parent directory. The output path
must avoid parent traversal, links and reparse points. Windows naming rules
apply on every platform, so a folder name with a colon, a trailing dot or
space, or a device name such as `aux` is refused on Linux too. A run folder
can therefore be copied to Windows unchanged. The six managed files
must be regular files with a single link. On resume the manifest must match,
including its source revision and solver options. The runner retains the
complete LF-terminated prefix of result records, discards a torn last record
and regenerates the deterministic archives and summary. A complete row does
not require another solve. Each kept row must match the regenerated instance:
exact keys and JSON types, selected IDs drawn from the instance, C1 and C3
recomputed with AND semantics, the planted cost, and the implications between
the flags. Results store objectives to nine places, which moves them by at most
5e-10, so resume applies evaluate's 1e-9 objective test with that margin. A
row labelled an alternative, or certified, must be a cover no dearer than
the plant whose stored objective is within 1.5e-9 of its cost. An
alternative's label must match that cost: cheaper only below the planted
cost by more than 1e-9, equal otherwise. A row labelled an engine error is
refused when it is a cover no dearer than the plant whose stored objective
matches its cost within 4e-10, because evaluate would have labelled it an
alternative. Between 4e-10 and 1.5e-9 either label is accepted, since the
rounding hides which one evaluate gave. `planted_overlap` must equal the
recomputed overlap, and `phase` must be one of the engine's four phases. A
solve that reports any other phase stops the run before its row is
written, so the run can still be resumed.
A row that fails is refused with an error rather than repaired.
The solver's own outputs, its phase, LP bound and wall time, cannot be
recomputed without solving again. A deliberate edit to them that keeps the
row consistent is accepted, for example relabelling a `greedy` row as
`reduction`.
Archives and the summary are written to temporary files named
`.stream1-<name>-<random>.partial` and then renamed. Resume and overwrite
check and remove such leftovers from a killed run. They refuse a link or a
non-regular file. A missing or edited `.gitignore` is restored on resume.
Explicit overwrite applies only to managed files and leftovers, and only in
an empty folder or a Stream 1 run folder. The archives, manifest, summary and
`.gitignore` are created owner-only (0600 on POSIX) through those temporary
files; `results.jsonl` follows the umask.

## Departures from the specification

The implementation departs from the specification in the places below. Each
is deliberate. Edits E1 to E8 in [SPEC_EDITS.md](SPEC_EDITS.md), applied in
`4e054f9`, resolved five of the eleven earlier departures: the sign of δ,
the certificate argument with a positive gap, "the known optimum" and C3,
the definition of density, and base-mode ground truth. The optional edits E9
and E10 were not applied.

| Spec lines | Specification | Implementation | Reason |
| --- | --- | --- | --- |
| 1484–1486 | An exact ILP | HiGHS with a relative MIP gap of 0 | Absolute gap and feasibility tolerance stay at 1e-6, so an exact phase can be one cost unit above the optimum. Such rows are flagged for review. |
| 1473–1476, 1529–1530 | Device profiles from the taxonomy and a knowledge-base prior | Abstract numbered signals and structural instances. No physical distributions or likelihoods | The sweep tests the solver on structure. The curated `generate_fde_corpus` remains the domain set. |
| 487–500, 571–578 | SCPR definition and P-ILP without conjunctive reason sets | Covering pairs (A_i, R_i) with AND semantics, linearised in the ILP and LP | The engine's (U, R, E) model. C1 checks every factor of an AND. |
| 1695–1696, 607 | Adversarial costs maximise greedy's ratio. Figure shows δ = 0.72 | Greedy traps in every cell. Odd-cycle gadget (δ ≥ 0.1) only in 118 of 225 adversarial cells, never for k = 1. Dense cells add a larger LP gap from the AND relaxation | Traps take priority where one block cannot carry both. The 0.72 figure is illustrative and is not produced by the corpus. |
| 1835–1846, 1815–1819 | Reason-per-line text schema and an optional Python-specific export | Versioned JSON Lines and a pair-per-line text grammar. No pickle | The reason-per-line schema cannot hold an AND. Executable deserialisation is excluded on security grounds. |
| 1785–1826 | Public generator, web service and custom costs | Local library and CLI only | Separate later work. |
