# M04 report: nonlinear transformation analysis and affine S-box generator V2

Status: **experimental, unaudited**. Generator V2 is not advertised as secure, as stronger than AES, or as a new primitive. The cipher must not protect real data; the standard authenticated-encryption layer stays responsible for confidentiality and integrity.

## 1. What was done

- M03 was checkpointed first as a local commit (`02e2c62`, 335 tests, 0 warnings); M04 stays uncommitted.
- Exact S-box analysis `SBoxAnalyzer` (bijectivity, DDT, Walsh by fast transform, LAT, nonlinearity, Moebius degree, fixed points, cycles) with a naive independent reference in the tests (`NONLINEAR_ANALYSIS.md`).
- `BinaryMatrix8`, FIPS 197 AES table, `AffineSBoxBuilder`, shared `ProfileParts`, `CipherProfileGeneratorV2` (`GENERATOR_V2_SPECIFICATION.md`). V1 public behaviour is unchanged; supported versions are `[0, 1, 2]`.
- Independent Python oracle `tools/research/dcl_generator_v2_oracle.py` (stdlib) and an optional NumPy analysis script; a cross-check script compares them with the C# output.
- Experiments on the 1,000 M03 seeds and a 128-seed holdout, 8,000 + 1,024 S-boxes per version (`M04_RESEARCH_RESULTS.md`, `data/m04_*`).

## 2. Results in one table

| Claim | Evidence |
| :--- | :--- |
| All 335 existing tests pass; V1 vectors unchanged | Release run: 412 tests, 0 failed, 2 skipped (the opt-in experiments); the experiments themselves pass when enabled |
| 75 new tests (3 external V2 vectors, matrices, AES, builder, analyser, generator) | `tests/DCL.Cryptography.Tests/{Analysis,Mathematics,Generation}` |
| External V1 distributions reproduced | exactly, by C# and by NumPy (`data/m04_study_summary.json`, `m04_py_distributions.json`) |
| External V2 vectors A, B, C reproduced | by the C# tests, by the project oracle, and by a separately written implementation made by the mathematical reviewer from the written specification alone |
| V2 tables: bijective, delta 4, NL 112, degree 7 | 9,024 of 9,024 tables (8,000 study + 1,024 holdout) |
| C# and Python agree | 2,256 profiles and 16,000 S-boxes, 0 mismatches (`data/m04_crosscheck.txt`) |
| Mutation testing | 29 of 29 targeted mutations detected on the final tree (compiles, tests ran, at least one failed); 0 build errors, 0 survivors, 0 timeouts (`evidence/mutations_m04.txt`) |

## 3. Reviews (independent of the implementer)

- **Mathematics (Opus-class reviewer).** Regenerated all three V2 vectors and the three V1 vectors from the specifications alone; verified the DDT and Walsh transformation formulas numerically; found the analyser's definitions correct. Findings: the "empirical" label of the V2 invariants understated a proof (fixed); the constant in the Walsh formula depends on `A` (fixed); `max_{a,b != 0}` notation ambiguous (fixed); the absorption-of-affine-layers discussion understated what simple algebra already settles (rewritten); two stale version statements in older specifications (fixed); spec lacked round orders and the row-order convention (added).
- **Architecture.** V1 is provably byte-for-byte unchanged by statement-level comparison of the extraction; findings were documentation nits (stale class summary, `Analysis` missing from the dependency test list: fixed). Two accepted: the small duplication between the two generators, and the unused public `TransformationsPerRound` constant.
- **Defensive security (Opus-class reviewer).** No blocker or major finding. All loops are bounded; decoding never regenerates; a version label is not trusted. Findings: one sentence of the V2 specification could be read as a guarantee for every profile labelled version 2 (reworded); label length unchecked in an internal constructor (guard added); `__pycache__` not ignored (added to `.gitignore`); failure-code documentation updated.
- **Tests and experiments.** The vacuous-pass check found no shared-table problem. Findings: one tautological assertion and two placeholder assertions (fixed); no timeout in the mutation runner (added; a timeout is reported separately and never counted as detected); the holdout S-box metrics are compared with the oracle only through the profile fingerprints, not metric by metric (**open**, see limitations); result files contain wall-clock timing fields and are not byte-reproducible.

## 4. Limitations

1. The S-box quality of V2 is inherited by affine equivalence from AES; it is established mathematics, not a contribution. Nothing is shown about diffusion, trails over 8 rounds, key schedule or attacks.
2. Fixed points are uncontrolled (0 to 7 per table).
3. The number of distinct V2 tables is unknown; parameter counts must not be quoted as such. Distinct tables do not imply distinct effective ciphers: the whole V2 cipher is an SPN with the fixed AES S-box and round-dependent GF(2)-linear layers.
4. Holdout S-box metrics (1,024 tables) were not cross-checked metric by metric against Python; the V2 invariants are proved, and the study cross-check covers 16,000 tables.
5. Latencies are single-run wall-clock times on one machine.
6. `run_mutations_m03.py` targets the M03 code layout and no longer applies after the `ProfileParts` extraction; its V1 coverage is replaced by mutations M18, M25 to M27 of `run_mutations_m04.py`.
7. The test project must be run with the test runner executable or with `scripts/test-crypto.ps1`; plain `dotnet test` from the repository root is not supported by the existing setup.

## 5. Potential research contribution

Modest: a documented, reproducible comparison of random-permutation S-boxes against affine-equivalent AES variants inside a profile-generation framework, with exact data, a frozen specification, independent oracles and mutation evidence. It is not original cryptographic mathematics.

## 6. Next

`M05_RESEARCH_PROPOSAL.md`: diffusion, branch numbers and dynamic MDS matrices over GF(256). Not started.

## Addendum: external audit finding D-08

`SBoxAnalyzer.IsBijective` and `SBoxAnalyzer.CycleLengths` read an uninitialised `stackalloc bool[256]`. Corrected with `seen.Clear()` (ADR-026). This is a portability and correctness issue; the external reproduction confirmed that the experimental outputs of M04 were correct, and they were regenerated after the correction with identical results (see M05_REPORT.md). New tests: `StackallocRegressionTests`.
