# M02 report: reversible transformation engine

Date: 2026-12-18. Status: implemented and verified; not committed. Experimental; **no security claim**.

## 1. Delivered
- Five transformation classes and `ExperimentalTransformationPipeline` in `DCL.Cryptography.Transformations` ([TRANSFORMATION_CATALOGUE.md](TRANSFORMATION_CATALOGUE.md)).
- Extended `ReversibilityHarness` (no mutation on rejection, zero allocations, concurrency; returns counts).
- Replacement architecture tests (A3 to A6) for the obsolete M01 assertion.
- M01 audit corrections D-01 to D-05 (see M01_REPORT.md section 8).
- Documents: MATHEMATICAL_FOUNDATIONS, TRANSFORMATION_CATALOGUE, VERIFICATION_METHODOLOGY, M03_RESEARCH_PROPOSAL, ADR-013 to ADR-017.

## 2. Verification results (actual runs, 2026-12-18)
Environment: Windows 11 (10.0.26200), 13th Gen Intel Core i7-13650HX, .NET SDK 10.0.401, xUnit v3 4.0.4 on Microsoft.Testing.Platform.

| Item | Result |
| :--- | :--- |
| Restore, Release build (`--no-incremental`) | 0 warnings, 0 errors |
| Full suite | 269 total, 269 passed, 0 failed, 0 skipped (about 8 s) |
| Framework test cases | 149 existing (147 M01 + 2 correction tests) + 120 new = 269; 180 `[Fact]`/`[Theory]` methods in total |
| Format check (`dotnet format whitespace --verify-no-changes`) | exit 0 |
| `git diff --check` | no whitespace errors |
| External reference vector | all 5 intermediate states and all 5 reverse steps match; the final pipeline run and the independent Python derivation agree |
| Exhaustive checks | 65,536 GF products vs oracle; 255 inverses; 6 tables x 256 values x 16 positions; 4 words x 32 amounts x 32 bits; 128 key bits |
| Harness states (main) | 22 configurations x (134 edge + 10,000 random) = 222,948 states, seed `20240601 + name length` |
| Harness states (stress) | 22 x (134 + 100,000) = 2,202,948 states, seed 777 |
| Round-trip checks | each state is checked in both inverse directions: 2 x 2,425,896 = 4,851,792 (all passed) |
| Allocation | 22 configurations x 5,000 iterations x (Forward + Inverse) = 220,000 measured calls, exactly 0 managed bytes allocated each |
| Concurrency | 22 configurations x 8 threads x 2,000 states x 2 directions = 704,000 comparisons with sequential results, 0 differences |
| Mutation testing | 22 of 22 mutants killed (isolated copy, original tree untouched); details in `evidence/mutation-testing.txt` |

Counts are those of the harness arithmetic and the loops above, not additional framework test cases. The stress run adds states but no new kind of check.

## 3. Independent reviews
- **A Mathematical correctness (opus):** no defects. Re-derived all five reference states in Python from first principles. Nits: a misleading comment, reliance on a production inverse in one assertion (covered elsewhere), reversal permutation cannot show direction (3-cycle tests do).
- **B Architecture (sonnet):** no blocker or major. Corrected: wrong `ParamName` in argument exceptions. Noted, not changed: `IDisposable` not on the contract (documented), constructors use validator internals (ADR-013), descriptor-to-class switch lives in the pipeline, `ARCHITECTURE.md` diagram predates M02 (paragraph 6a added).
- **C Defensive security (opus):** no blocker or major. Corrected: subkey hidden from the debugger view, pipeline array creation moved inside the cleanup `try`, `CheckPermutation` length and size guard, race-with-`Dispose` documented. 
- **D QA (sonnet):** found one real gap (a disposed pipeline whose last step is not keyed was untested; mutant survived). Corrected with a regression test and mutation M22. Also removed vacuous assertions, strengthened leak checks, extended A5 to local variables and generic arguments.
- Reviewers did not implement the code; the implementer did not approve it.

## 4. Remaining limitations
Engineering: A5 cannot see calls made inside method bodies (only fields, signatures, locals); `Dispose` must not race with use and zeroization is best effort; allocation measurement is count-warmed, not tiering-aware; one runtime and one machine; tests use reflection on a private field and on internal type names; `IReversibleTransformation` does not extend `IDisposable`.
Mathematical: reversibility is not security; no nonlinearity, diffusion, differential or linear measurement; accepted matrices may have no diffusion; a zero subkey is accepted; sampled tests are not proofs.

## 5. Technical debt
Extract an internal `ParameterRules` class from the validator; an internal `TransformationFactory` for the descriptor mapping; a possible `Experimental` namespace or `[Experimental]` attribute; CI-level mutation testing instead of a scratch script.

## 6. Scope kept
No file encryption, mode, padding, key schedule, key derivation, generator or analysis module was added. M03 is not started; see [M03_RESEARCH_PROPOSAL.md](M03_RESEARCH_PROPOSAL.md).
