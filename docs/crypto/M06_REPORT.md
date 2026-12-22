# M06 report: layer-aware generation (V4), exact multi-round bounds, equivalence classes, key schedule design

Status: experimental research milestone, uncommitted, for external review. Nothing here claims that V4 is more secure than AES or a new independently secure primitive. The experimental cipher must not protect real confidential information on its own (standard authenticated encryption stays responsible).

## 1. Scope delivered

1. **Generator V4** (`CipherProfileGeneratorV4`, label `DCL-128/v4/profile`): column-complete byte permutation and byte-aligned rotations; V0 to V3 and DCLP v1 (2,505 bytes) unchanged. Specification: GENERATOR_V4_SPECIFICATION.md. ADR-033, ADR-034, ADR-035.
2. **Proof** that every V4 round layer has `B_diff = B_lin = 5` (maximal for the architecture), independently re-derived with the gaps fixed: M06_PROOF_REVIEW.md.
3. **Multi-round bounds**: lemma floor for every V4 profile, exact byte-support minimum per profile and window (differential and linear: the two tables are identical because the MDS column condition is symmetric, so the 896 C# windows are 448 independent values), C# and Python implementations that agree: MULTI_ROUND_ANALYSIS.md.
4. **Equivalence analysis** (proposal question 3): PROFILE_EQUIVALENCE_ANALYSIS.md.
5. **Key schedule and integration boundary** (questions 4 and 5, design only): KEY_SCHEDULE_RESEARCH.md.
6. Independent Python oracle, cross-checks with negative tests, mutation tests, six independent reviews (section 6).

M05 closure items were re-confirmed (section 5).

## 2. Main results

- **V4 layers**: 11,072 of 11,072 measured layers (1,000 study seeds plus three holdouts) have exact `B_diff = B_lin = 5`; for comparison V3 had 134 of 8,000 study layers at 5 in both directions (7,866 below 5 in some direction, 344 with a 3; over all 11,072 V3 layers: 202 at (5,5), 470 with a 3). The mathematics is proved for every seed from the generator invariants (Theorem 2); the generator code is checked by tests and 11,072 measured layers, not formally verified for all 2^256 seeds; the proof's hypotheses are byte-aligned rotations, a column-wise MDS matrix, and byte permutations elsewhere.
- **Multi-round**: the lemma floor is proved; the DP minima are exact within a relaxed model (necessary MDS condition, argument reviewed once, two implementations agree on 896 windows, not formally verified), lower bounds on active S-boxes and not probabilities. Lemma floor 5, 6, 10, 11, 15, 16, 20 active S-boxes for 2 to 8 rounds for every V4 profile. The exact model minimum over 66 profiles and every window is 5 to 5 (2 rounds), 6 to 9 (3), 10 to 25 (4), 20 to 50 (8). About half of the 4-round windows (169 of 330) sit at the floor 10 (AES: 25): the proved guarantee is weak for those draws. Whether real trails with so few active S-boxes exist is open.
- **MILP (bit level)**: did not converge (six 900 s runs, dual bound 1); replaced by the exact byte DP, which is valid for V4 only. V1 to V3 keep only the lemma bound (their rotations are not byte-aligned). The MILP result is recorded as non-conclusive, not used.
- **Equivalence**: all V2+ S-boxes are affine-equivalent to the AES S-box; each table has exactly 2,040 parameter preimages (2^129.43 distinct tables); V4 distinct round layers 2^94.935 (73,440 = 255 * 3 * 96 parameter draws per layer, exact if the relation group is complete). The class count is an upper bound; nothing is claimed about collisions between seeds.
- **Key schedule**: baseline two-level HKDF-SHA-256, labels, test plan, open questions. Draft vectors recomputed in review C (one vector was wrong and is corrected).

## 3. Defects found and corrected during M06 (honest list)

| Id | Defect | Found by | Fix |
| :--- | :--- | :--- | :--- |
| M06-D1 | The Python byte-support DP re-indexed the output pattern with `pb` instead of `pb^-1`; the AES self-test (identity `pb`) could not detect it; 107 of 896 windows disagreed with C# | C#/Python window cross-check, then naive enumeration | corrected, regression test `test_m06_byte_dp.py`, all Python data regenerated; earlier numbers void |
| M06-D2 | KEY_SCHEDULE draft vector KS-1b contradicted its own formula | review C | recomputed |
| M06-D3 | Proof gaps G1 to G8 (linear proof used an unproved identity, "5 is maximal" argument invalid for some orders, wrong cited file) | independent verification | corrected text in the specification and M06_PROOF_REVIEW.md |
| M06-D4 | Logic error in the equivalence document (an upper bound used to infer distinct profiles) | reviews A, C | removed |
| M06-D5 | 22 test gaps in the generator and analyser (e.g. a provenance check that always returns true passed all tests); 2 further gaps from review D | mutation testing, review D | 20 new tests in `ByteSupportRealLayerTests` (2), `M06AdditionalTests` (13), `M06ReviewDTests` (5) |
| M06-D6 | `ByteLayer.FromRound` and `HmacSha256ByteStream.ComputeBlock` lacked precondition checks | reviews B, C | checks added |
| M06-D7 | ADRs and version lists missing for V4 | review B | ADR-033 to 035, ARCHITECTURE and INTEGRATION_CONTRACT updated |

## 4. Verification (actual results)

- Default suite: **566 tests, 556 passed, 0 failed, 10 skipped** (optional experiments). Count at the start of this orchestration session (V4 and its first tests already present): 545/536/0/9; M05 closed at 518 (512 passed, 6 skipped). Build: 0 warnings, 0 errors. `dotnet format --verify-no-changes`: clean (after one formatting correction of the M06 test files).
- Python cross-check V4 (`crosscheck_m06.py`, full oracle recomputation without cache, repeated by the orchestrator after the agent's own run): 653,531 comparisons, 0 mismatches (5,536 profile rows, 44,288 layer rows, 240 summary values); non-deterministic timings and the C# round-trip flag are excluded and stated. 57 negative tests (`test_crosscheck_m06.py`) damage a copy and require failure.
- Window cross-check (`crosscheck_m06_windows.py`): 896 windows, C# analyser versus Python DP, identical after D1; every value at or above the proved lemma floor.
- Independent verifier (`verify_m06_independent.py`, own GF, generator and exact search): ALL CHECKS PASSED; 344 real V4 layers (5,5); frozen vectors equal in spec, Python oracle and C#.
- Mutation testing: 95 mutations, 88 detected, 7 equivalent mutants with written arguments (A24 and A35 only with respect to the minimum), 0 test gaps on the final tree (first run: 59 of 90 on the earlier suite; history in the summary).
- M05 cross-check tests (`test_crosscheck.py`): 21 of 21 pass (19 damaged-data tests that must fail the cross-check, 2 positive controls).

## 5. M05 closure confirmation

The M05 closure addendum (M05_REPORT.md section 9) is confirmed: `crosscheck_m05.py` and `crosscheck_m04.py` fail on every damaged copy (`test_crosscheck.py`: 19 negative tests and 2 positive controls, 21 OK, rerun in M06); the D-08 fix (`seen.Clear()`) and its regression test are in the default suite. The full 42-mutation M05 rerun was not repeated: the M05 production code did not change in M06 as far as the working tree shows (outside the new V4 files and `ByteSupportTrailAnalyzer.cs` the `src/` changes are the version list in `ProfileLimits.cs`, the V4 stream label and two precondition checks in `HmacSha256ByteStream.cs`; this is read from `git status` of an uncommitted tree, not from a commit diff), so the result recorded in M05 stands.

## 6. Reviews

A mathematics, B architecture and compatibility, C security and claims, D test quality, E documentation consistency, F reproducibility and data integrity. Findings of A to D and their corrections are listed in section 3; E and F results are in section 9.

## 6b. Answers to the five proposal questions
1. Layer-aware generation: yes, V4. No rejection filter on the support-rank search was used (so no acceptance rate exists); the structural route (column-complete permutation, byte-aligned rotations) gives branch number 5 by proof. A filter on multi-round minima is left open (V5).
2. Exact multi-round bounds: lemma floor for all V4 profiles; exact relaxed-model minima per profile and window; MILP did not converge; hull and trail-dependency bounds are not established.
3. Affine-layer absorption: PROFILE_EQUIVALENCE_ANALYSIS.md (all S-boxes are inversion up to affine maps, constants absorbed, layer counts).
4. Key schedule: design only, KEY_SCHEDULE_RESEARCH.md.
5. Integration boundary: the experimental cipher stays inside a standard AEAD (AEAD outermost, tag verified before the key schedule runs, inner layer optional and never alone), KEY_SCHEDULE_RESEARCH.md section 4. Note: the engine milestone formerly called M06 is renumbered (RESEARCH_ROADMAP.md, INTEGRATION_CONTRACT.md); some older text still says "M06 engine".

## 7. Limitations and open problems

- No bound on differentials, linear hulls, or any attack other than the trail-count relaxation; no trail probabilities; no security claim.
- Multi-round bounds are relaxed-model lower bounds and are not shown to be attained; V1 to V3 only have the lemma bound.
- A bit-level exact treatment of non-aligned rotations (MILP/SAT) did not converge and is open; a V5 generator that filters on the 4-round minimum was not built.
- Equivalence counts are upper bounds on classes; cross-round gauge freedoms were not quantified.
- Oracle, code and specifications come from one team and shared tooling; the independent verifier and reviewers reduce but do not remove that risk. The reviewers could not examine every artefact (their stated limits are in the evidence).
- The uncommitted tree also contains the M05 closure changes (modified M05 tests and `ProfileLimits.cs`); nothing is committed, pushed or merged.
- The key schedule is design only; no implementation, no vectors from a C# implementation.

## 8. Sources

Opened and checked in M06: RFC 5869, NIST SP 800-108 Rev. 1 (landing page and text), Microsoft Learn pages for HKDF and Kmac128 (details and the sources that could not be opened are listed in KEY_SCHEDULE_RESEARCH.md section 8). The AES minimum numbers of active S-boxes (1, 5, 9, 25) are the published values used as a model self-test; the M05 sources list applies otherwise.

## 9. Closing: reviews E and F
- **E (documentation consistency)**: no blocker; 6 major, 12 minor, 5 nit findings, all stale or contradictory text, no wrong data. Corrected: version lists, ADR numbering, baseline label, wording of "proved" versus "checked", the equivalence document's exact-versus-bound wording, roadmap renumbering, test and mutation counts. Not corrected (cosmetic or historical): older "M06 engine" labels inside INTEGRATION_CONTRACT.md and ARCHITECTURE.md (explained by the renumbering note above), source ordering in KEY_SCHEDULE_RESEARCH.md section 8.
- **F (reproducibility and data integrity)**: no blocker, no major. Every quoted command ran as written; `m06_windows.py` output is byte-identical to the stored CSV (SHA-256 `117852f7...f8c5b`); `m06_multiround_python.jsonl` is consistent with the corrected DP; no timestamps or absolute paths inside `m06_*` data apart from machine-specific timing fields (listed in the review, excluded from comparisons). Corrected: the hard-coded output path of `m06_run_multiround.py` (now `M06_OUT_DIR` or a repo-relative default), a numpy dependency note, a machine path in the mutation summary, the stated duration of the equivalence script. Accepted: `m06_milp_driver.log` is a six-line extract of the driver output (the only MILP lines, documented as raw lines), and the mutation log is a cumulative history with the final run marked "FINAL RUN".
