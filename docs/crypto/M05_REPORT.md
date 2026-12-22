# M05 report: dynamic maximum diffusion and Generator V3

Status: experimental research milestone, uncommitted for external review. Nothing here claims that V3 is more secure than AES or a new independently secure primitive; the experimental cipher must not protect real confidential information on its own (standard authenticated encryption stays responsible).

## 1. Scope delivered
- M04 checkpoint committed first (commit `91680db`), including finding D-08.
- Exact diffusion analysis (internal): GF(2^8) matrix rank, submatrices, determinant, 69-minor MDS test, differential and linear branch numbers by the support-rank criterion with verified witnesses; a 128x128 binary round-layer analysis (`Analysis/`).
- Generator V3: V2 with the mixing matrix replaced by a Cauchy matrix `1/(x_i XOR y_j)` over eight parameters from a partial Fisher-Yates shuffle; label `DCL-128/v3/profile`; versions `[0,1,2,3]`; DCLP v1 and 2,505 bytes unchanged.
- Independent Python oracle and exact diffusion code; C#/Python cross-check; controlled experiments; mutation tests; four independent reviews.

## 2. D-08 (portability and correctness)
`SBoxAnalyzer.IsBijective` and `CycleLengths` allocated `Span<bool> seen = stackalloc bool[256]` and read it before writing it. C# does not guarantee zeroed `stackalloc` memory (zeroing depends on the `SkipLocalsInit` attribute and on the runtime/JIT), so correctness depended on a platform behaviour. Fix: `seen.Clear()` in both methods. Every other `stackalloc` site was reviewed (each buffer is fully written before it is read or cleared); no further change was justified. The external reproduction confirmed the existing experiment outputs, so they are not claimed to have been wrong, and the experiments were rerun after the fix with identical results. Regression coverage: `StackallocRegressionTests` (source guard on all `stackalloc` sites; the behavioural tests cannot fail on this runtime without the fix, which is stated in the test). See ADR-026.

## 3. Mathematics (proofs are in the specification documents)
- Cauchy lemma: for distinct `x_1..x_n, y_1..y_n` (all `x_i + y_j != 0`) every square submatrix of `[1/(x_i + y_j)]` is non-singular (determinant formula; here a polynomial-evaluation proof). Hence the 4x4 V3 matrices are MDS, with differential and linear branch number 5 (GENERATOR_V3_SPECIFICATION.md section 5).
- Support-rank criterion: a non-zero `x` supported in `I` with `Mx` supported in `J` exists iff `rank(M[J^c, I]) < |I|`; minimising `|I| + |J|` gives the exact branch number and a kernel witness (DIFFUSION_ANALYSIS.md).
- Linear branch number: with the trace pairing, `L_M^T D = D L_{M^T}`, so `B_linear(M) = B_diff(M^T)`.
- Whole round: the 4x4 branch number is not the branch number of the complete 128-bit layer; the layer is analysed from the real transformations. Sound multi-round statement used: `a_r + a_{r+1} >= B(L_r)` (two-round lemma), nothing from the AES wide-trail theorem.

## 4. Results (details in M05_RESEARCH_RESULTS.md)
- External distributions reproduced: V1 `3:7, 4:1860, 5:6133`; V2 `3:6, 4:1865, 5:6129`; V3 `5:8000`; no discrepancy. The expected numbers exist only in test assertions and the oracle's assertion block.
- Three external V3 vectors reproduced by the C# generator, by the Python oracle and by an independent review; inverse execution verified.
- All 8,000 V3 S-boxes: bijective, delta 4, NL 112, degree 7; all 8,000 V3 matrices MDS with B_diff = B_lin = 5. Holdouts (M04 and the new M05 set) behave identically.
- Whole round (10 sampled seeds per version): exact layer branch numbers are 3 or 4 (rarely 5 for V1); V3 gains little at layer level, since the byte permutation and rotations undo part of the local diffusion. This is a finding, not a defect, and motivates M06.
- Matrix construction: Cauchy 100 % MDS with 8.12 bytes per matrix; unconstrained invertible 76.4 % MDS; bounded random MDS filter 100 % MDS with 1.32 attempts on average (cap never reached).

## 5. Verification (actual results; raw files in the review archive `evidence/`)
- Restore and Release build: 0 warnings, 0 errors.
- Default suite: 518 tests, 512 passed, 0 failed, 6 skipped (the optional experiments); previous baseline 412 tests. Optional experiments: M04 2/2 passed, M05 4/4 passed. Regenerated data equals the committed data in every deterministic column (23 files).
- Python oracles: self-tests pass; cross-check 110,316 checks, 0 mismatches.
- `dotnet format --verify-no-changes`: clean. `git diff --check`: clean. No vulnerable packages. Secret and whitespace scan: no hits.
- Mutation testing: M04 29/29 (after D-08); M05 42 of 42 non-equivalent mutations detected (the N12 equivalent mutant is excluded and explained; N41 exposed a test gap that was closed; N12b added). Details: evidence `m05_mutations_summary.md`.

## 6. Reviews and corrections
Four independent reviews (math, architecture/compatibility, security, test independence) plus an independent spec-only QA test file (30 tests, pass). Applied corrections include: specification clarifications and a residue-free Cauchy proof; ADR-032 (analysis layer position) and architecture test A8; a cap of 8 for the exact search and `long` size arithmetic (security review L-1, L-2); V3 provenance and supported versions in the integration contract (L-3); a double-checked lazy cache (I-1); runner baseline and equivalent-mutant handling; stronger tests; corrected documents. Unresolved: items below.

## 7. Remaining limitations and open problems
- No exact multi-round active-S-box bound beyond the two-round lemma; no trail probabilities; no claim about the full cipher. Open research problem.
- Whole-round analysis uses 10 sampled seeds per version; layer branch numbers of 3 or 4 are measured, not bounded for all profiles.
- V3 matrices lie in the (public) Cauchy family, at most about 2^55.8 distinct matrices.
- The oracle, the C# code and the specifications come from one team: agreement shows consistency with the specification, not correctness of the specification. Reviewers could not build or run everything (their stated limits are in the evidence files).
- Several literature sources could not be opened (listed in M05_RESEARCH_RESULTS.md) and are not cited as support.
- Not implemented by design: key schedule, file encryption, AEAD, container, M06.

## 8. Sources (opened and checked; statements they support are reproduced in our own documents)
See M05_RESEARCH_RESULTS.md section 9 for the exact list and the sources that could not be verified.

## 9. Closure addendum (M06 section 0)

- `crosscheck_m05.py` and `crosscheck_m04.py` were hardened: exact column lists, no empty or extra fields, unique identifiers, key sets compared with the sets derived from the experiment design (not from the data), every row of both sides compared by key (the first versions skipped missing whole-round rows and used `zip`, which hides surplus rows, and hid duplicates in dictionaries). 21 negative tests (`tools/research/test_crosscheck.py`) damage a copy of the data (drop 191 of 192 whole-round rows, drop one row, duplicate rows, change identifiers, add rows or columns, blank a field, change a value, delete a file) and require the cross-check to fail; the unmodified data passes. M05 comparisons are now 323,542 (before: 110,316 because the old script counted only the rows it happened to visit).
- All 42 non-equivalent M05 mutations were run again on the final tree (518 tests, baseline green first): 42 of 42 detected.
- Equivalent mutant N12 (`total + 1` only for the full input support, `|I| = 4`): the branch number of an invertible 4x4 matrix is at most 5, because a single non-zero input byte already gives `1 + 4 = 5` (a pair with `|I| = 1`, `|J| <= 4` is always feasible). A pair with `|I| = 4` has total at least `4 + |J| >= 5` since `J` is non-empty for an invertible matrix. The search replaces its best value only on a strictly smaller total, so raising the total of the `|I| = 4` pairs by one can never change the returned value, and the witness is verified by weight, not by position. The mutant is therefore equivalent with respect to the specified output and is excluded from the denominator.

### M07 audit note (2026-12-19): verification of the final M05 mutation evidence

- Evidence in `DCL_M05_Review.zip` (opened with Python zipfile; SHA256SUMS of all 107 src/tests/tools files verified): `evidence/m05_mutations_run1_results.txt` (42 mutations N01-N42, baseline 486 tests: 40 DETECTED, 2 SURVIVED = N12, N41), `evidence/m05_mutations_run2.txt` (= `run2_stdout`, baseline 518 tests green: N12 equivalent survivor, N12b DETECTED, N41 DETECTED, "DETECTED 2 of 2 non-equivalent"), `evidence/m05_mutations_summary.md`. `run_mutations_m05.py` in the zip is byte-identical to the repository copy and lists 43 entries (N01-N42 plus N12b; N12 is the equivalent one), i.e. 42 non-equivalent.
- What the committed evidence proves: 40 of the 42 non-equivalent mutations were detected against the 486-test suite, 2 (N12b, N41) against the 518-test final suite; no build error is counted as a detection. What it does NOT prove: the sentence in section 9 ("all 42 non-equivalent M05 mutations were run again on the final tree (518 tests ...)") is not supported by a raw log; no single run of all 42 against the 518-test tree is in the zip.
- Resolution: the 43 M05 mutations were run in one pass on a copy of the archive's own final tree (518-test baseline green first, 0 build errors): N12 (equivalent) SURVIVED, every other mutation DETECTED, "DETECTED 42 of 42 non-equivalent mutations (1 equivalent mutant(s) excluded)". The claim is therefore true. The raw log of this re-run (file time 2026-12-18 17:01, one BASELINE line with 518 tests, 43 result lines, final line "DETECTED 42 of 42 non-equivalent mutations") is now stored as `data/m05_mutations_final_rerun.txt` (SHA-256 `adbfffec3b59878268d93bada5766c4c3b251bb6562055d6e93dd9df3ef7c217`), copied unchanged from the scratch evidence directory during the M07 closure; the earlier statement that it was a 2026-12-19 run was wrong about the date. The same runner cannot be applied verbatim to the current M06/M07 tree (N27 no longer matches because version 4 was added to the supported list), so the 42/42 statement refers to the M05 final tree only.
