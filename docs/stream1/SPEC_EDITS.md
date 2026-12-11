# Specification edits for Stream 1

Status: E1 to E8 were applied in commit `4e054f9`, one line each, with no
other change to the file. E9 and E10 are optional and were not applied.

| | SHA-256 | Lines |
|---|---|---|
| Before (`7c3a4c1`) | `11372738787795ee31e6e4de360107fba01841552d3a52253bb5d20c366dc4ae` | 1,983 |
| After (`4e054f9`) | `32b7daf6dc0940e005c4763f757bae90fc1e9712583e53dc89127ea539893371` | 1,983 |

E4 was conditional on `certified` counting an exact answer with a positive
gap. That rule still holds, so E4 was applied. Each edit replaced one line
with one line, so the line numbers below hold for both versions. The `.tex`
has not been compiled here: `pdflatex` was not installed. The new lines
balance their braces and math delimiters, and the one cross-reference they
use, `thm:lpduality`, is defined on line 590 and was already cited on the
same line.

The text below is the proposal as reviewed.

- File: `docs/spec/CipherRescue_Comprehensive_Specification_v10.tex`
- Version the line numbers refer to: last changed in commit `7c3a4c1`, 1,983 lines,
  SHA-256 `11372738787795ee31e6e4de360107fba01841552d3a52253bb5d20c366dc4ae`.
- Each OLD block is one whole line, copied verbatim. Each occurs exactly once in the
  file. Leading spaces are significant.

Priority:
- **Necessary**: the specification contradicts itself, the mathematics, or the
  generator as now built.
- **Conditional**: needed only if the named decision stands.
- **Optional**: wording.

| Edit | Line | Priority | Subject |
|---|---|---|---|
| E1 | 604 | Necessary | Sign of the gap in the `fig:lp-geometry` caption |
| E2 | 1484 | Necessary | Sign of the gap in C2 |
| E3 | 1485 | Necessary | Why a zero gap certifies optimality |
| E4 | 1486 | Conditional | A positive gap does not make an exact answer suboptimal |
| E5 | 1494 | Necessary | Definition of entailment density |
| E6 | 1489 | Necessary | C3 when the plant is not the unique optimum |
| E7 | 1476 | Necessary | "Known optimum" |
| E8 | 1510 | Necessary | Ground-truth modes are base modes |
| E9 | 1846 | Optional | The reason-per-line schema cannot hold an AND |
| E10 | 603, 1483 | Optional | "Duality gap" names the integrality gap |

---

## E1 (necessary), line 604: sign of the gap in the figure caption

OLD:
```
    $\delta = z_{\mathrm{LP}} - z_{\mathrm{ILP}}$ is annotated.
```
NEW:
```
    $\delta = z_{\mathrm{ILP}} - z_{\mathrm{LP}} \geq 0$ is annotated.
```
Reason: for a minimisation problem z_LP <= z_ILP, so the current expression is never
positive. That contradicts the positive value quoted on line 607 and the UB - LB
convention used on lines 678 and 939.

## E2 (necessary), line 1484: sign of the gap in C2

OLD:
```
    $\delta = z_{\mathrm{LP}} - z_{\mathrm{ILP}}$ is recorded. When $\delta = 0$ the ILP
```
NEW:
```
    $\delta = z_{\mathrm{ILP}} - z_{\mathrm{LP}} \geq 0$ is recorded. When $\delta = 0$ the ILP
```
Reason: with the current sign, the flag condition "delta > 0" on line 1486 can never
fire for a valid answer. The new sign matches the harness field `delta`,
`SCPRSolution.duality_gap` and DESIGN.md.

## E3 (necessary), line 1485: the certificate argument

OLD:
```
    solution is certified optimal by strong duality (Theorem~\ref{thm:lpduality}). When
```
NEW:
```
    solution is certified optimal, because $z_{\mathrm{LP}}$ is a lower bound on the cost of every feasible integer solution (Theorem~\ref{thm:lpduality}). When
```
Reason: the certificate follows from the relaxation bound (weak duality). Strong
duality equates the LP primal and dual optima. It says nothing about the integer
answer.

## E4 (conditional), line 1486: a positive gap does not mean a suboptimal answer

Needed if the certification rule in DESIGN.md stays as implemented. Under that rule, an
answer from an exact phase counts as certified even when delta > 0, and delta > 0 only
raises `c2_review`.

OLD:
```
    $\delta > 0$ the instance is flagged for deeper analysis.
```
NEW:
```
    $\delta > 0$ the instance is flagged for deeper analysis; an exact ILP solution may still be optimal, because $\delta$ measures the relaxation rather than the returned cover.
```
Reason: an ILP solved to optimality with a zero MIP gap is optimal whatever the LP
bound. A positive delta then describes the relaxation, not the answer. The spec-C2
count (delta = 0 only) can still be derived from the per-row `delta` field.

## E5 (necessary), line 1494: define entailment density

OLD:
```
The synthetic corpus is generated across the parameter ranges shown in
```
NEW:
```
Entailment density is defined on covering pairs $(A_i, R_i)$, where selecting every reason in $R_i$ covers the signals $A_i$: with $I = |\bigcup_i (A_i \times R_i)|$, the density is $D = (I - |\calU|)/(|\calU|\,(|\calF| - 1))$, the fraction of possible signal--reason incidences beyond one per signal. The synthetic corpus is generated across the parameter ranges shown in
```
Reason: line 1508 gives a range for a quantity the specification never defines. This
is the definition in DESIGN.md, which the generator and the archive readers enforce.

Note: Definition `def:scpr` (lines 487-500) has no conjunctive reason sets, so this
edit introduces `(A_i, R_i)` here. Aligning that definition with the implemented
(U, R, E) model is a larger change and is not drafted.

## E6 (necessary), line 1489: C3 when the plant is not the unique optimum

OLD:
```
    warranted by the signal set.
```
NEW:
```
    warranted by the signal set. A planted diagnosis need not be the unique minimum-cost cover, so each disagreement is classified as an equal-or-cheaper alternative explanation or as a solver error.
```
Reason: in the adversarial family (generator version 2), the plant is the unique
optimum by construction. In the uniform and Gaussian families it is only feasible, and
review samples contained cheaper covers. A correct engine can therefore disagree with
the plant, and C3 as written would count that as a failure.

## E7 (necessary with E6), line 1476: "known optimum"

OLD:
```
profile and its solution verified against the known optimum.
```
NEW:
```
profile and its solution verified against the planted ground truth, which is feasible by construction and, outside the adversarial family, not necessarily the unique optimum.
```
Reason: under the uniform and Gaussian families the generator plants a feasible
diagnosis, not a proven optimum. The harness uses it as a cost witness.

## E8 (necessary), line 1510: ground-truth modes are base modes

OLD:
```
Ground-truth modes        & 1, 2, or 3 concurrent             & Validates multi-failure concurrent diagnosis \\
```
NEW:
```
Ground-truth modes        & 1, 2, or 3 concurrent base modes ($F_{01}$--$F_{07}$) & Validates multi-failure concurrent diagnosis \\
```
Reason: generator version 2 plants only base modes. Composite and concurrent labels
(F08-F35) appear only as distractors. Without this edit, "1 mode" could be read as one
composite label that names two or three base modes.

## E9 (optional), line 1846: the reason-per-line schema cannot hold an AND

OLD:
```
documented in the library \texttt{README}, and parseable from any programming environment.
```
NEW:
```
documented in the library \texttt{README}, and parseable from any programming environment. Instances whose covering pairs require a conjunction of reasons cannot be written in this schema and use a versioned pair-per-line schema instead.
```
Reason: DESIGN.md departs from lines 1843-1846 for this reason, and the specification
should say so. This concerns later public-library work.

## E10 (optional), lines 603 and 1483: "duality gap" names the integrality gap

OLD (line 603):
```
    diamond) is the nearest integer-feasible point. The duality gap
```
NEW:
```
    diamond) is the nearest integer-feasible point. The integrality gap
```
OLD (line 1483):
```
  \item \textbf{Optimality certificate.} The LP duality gap
```
NEW:
```
  \item \textbf{Optimality certificate.} The LP integrality gap
```
Reason: z_ILP - z_LP is the relaxation (integrality) gap. The LP duality gap is zero
by Theorem `thm:lpduality`. Lines 678 and 939 use the same term and would need the
same change for consistency.

## Flagged, no edit proposed

- Line 607 quotes "$\delta = 0.72$ (adversarial cost structure)". The figure is
  illustrative and is not produced by the corpus. In generator version 2 an LP gap
  comes from the odd-cycle gadget, which is present only when k >= 2. Do not cite
  0.72 as corpus evidence.
- Line 1717 expects a greedy ratio of x1.78 on adversarial-cost instances. That is a
  Stream 3 prediction. Version 2 traps are priced to maximise greedy's ratio (lines
  1695-1696), so the observed ratio may be quite different. No Stream 3 run has been
  made.
- Lines 1437 and 1466 say "LP-optimal" where the ILP answer is optimal and the LP
  certifies it. The wording is used throughout the specification, so it is left alone.
