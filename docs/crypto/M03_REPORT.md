# M03 report: deterministic dynamic profile generation (generator V1)

Date: 2026-12-18. Status: implemented and verified, not committed. Experimental and unaudited; no security claim.

## 1. Delivered
- `DCL.Cryptography.Generation`: `CipherProfileGenerator` (`Generate`, `GenerateFresh`, `MatchesGeneratedProfile`), `ProfileGenerationException`, and internal byte stream, bounded sampler and statistics. Specification: [GENERATOR_V1_SPECIFICATION.md](GENERATOR_V1_SPECIFICATION.md).
- M02 audit corrections: D-06 (snapshot, then validate, in four constructors; ADR-021) and D-07 (uniqueness terminology in the M03 proposal and the specification); test-owned disposable transformations and pipelines are now disposed.
- Independent Python reference implementation and study mode: `tools/research/dcl_generator_v1_oracle.py`.
- 1,000-seed structural diversity study with data: [M03_EXPERIMENT_RESULTS.md](M03_EXPERIMENT_RESULTS.md), `docs/crypto/data/`.
- Focused mutation runner: `tools/research/run_mutations_m03.py`.
- ADR-018 to ADR-021; [M04_RESEARCH_PROPOSAL.md](M04_RESEARCH_PROPOSAL.md).

## 2. Verification (actual runs, 2026-12-18)
Environment: Windows 11 (10.0.26200), 13th Gen Intel Core i7-13650HX, .NET SDK 10.0.401 (runtime 10.0.12), xUnit v3 on Microsoft.Testing.Platform.

| Item | Result |
| :--- | :--- |
| `scripts/test-crypto.ps1` (restore, Release build, tests) | 0 warnings, 0 errors; 335 total, 335 passed, 0 failed, 0 skipped (about 8 s) |
| Composition | 269 (M02) + 1 (D-06 regression) + 65 new = 335; 63 in `Generation`, 2 new architecture tests (A7, A8) |
| Formatting (`dotnet format whitespace --verify-no-changes`) | exit 0 for source and tests |
| Reference vectors A, B, C (C#) | exact match: first stream block, 2,505 bytes, SHA-256, type order per round, final state; inverse execution recovers every intermediate state |
| Independent regeneration | the repository oracle and a separate implementation written by a reviewer from the specification alone both reproduce all three vectors and all 1,000 study fingerprints |
| M01 and M02 vectors and tests | unchanged and passing |
| Mutation testing (M03) | 20 of 20 detected (build succeeded, tests ran, at least one failed); `evidence/mutation-m03-results.txt` |

## 3. Reviews (distinct responsibilities, none by the implementer)
- **Mathematical correctness and independent regeneration (opus):** no findings; exact match of everything it recomputed.
- **Architecture and integration (sonnet):** no blocker. Fixed: magic numbers replaced by `TransformationType`, statistics moved into the byte-source interface, `GenerateFresh` retry made testable, documentation cross-references. Left: static class with an internal overload (acceptable), A8 limited to signatures, fields and locals (renamed honestly).
- **Defensive validation and resource bounds (opus):** no findings above Minor. Fixed: retry path test (exactly 4 seeds, no other exception swallowed), `maxBlocks` validation, documented `InvalidProfileException`. Worst case per call: 65,536 HMAC blocks (2 MiB), stack use fixed and small.
- **Test independence and reproducibility (sonnet):** no blocker. Fixed: four mutations that did not build, a rotation vector with some zero amounts must be accepted, a rank-deficient non-zero matrix is scripted, the study asserts what it documents, an incorrect `configuration` literal.
- Limit of the D-06 test: single-threaded tests cannot distinguish "derived from the snapshot" from "derived from the caller span"; the property is by construction and by review.

## 4. Remaining limitations
Engineering: dependency tests A5 and A8 do not see calls inside method bodies; the generator is a static class with an internal test seam; latency numbers come from one machine; the diversity study is one run.
Mathematical: reversibility and structural diversity are not security properties. Distinct seeds do not guarantee distinct profiles or effective functions (one order-signature collision was observed among 1,000 seeds). Unbiased single draws do not establish global uniformity. No quality filter exists, so weak tables and diagonal matrices can be generated. Eight rounds is an experimental baseline.

## 5. Technical debt
Extract `ParameterRules` from the validator; an internal `ProfileGeneratorCore` type; call-level dependency checks; a CI job for the mutation runner; the M02 mutation runner is not yet ported into `tools/research`.

## 6. Scope kept
No key schedule, no key derivation from the seed, no quality filtering and no statistical or cryptanalytic module. M04 and Member 4's benchmarks are not started.
