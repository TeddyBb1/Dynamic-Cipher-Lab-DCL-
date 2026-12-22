# M07 mutation testing summary

Tool: `tools/research/run_mutations_m07.py` (standard library only; `MUT_ALL=1` runs all 300 definitions, the default runs a 52-mutation security-relevant subset). Merged raw log: `m07_mutations_log.txt` (latest result per mutation, source run in brackets). CLI cancellation mutations: `m07_cli_mutations.txt`.

The real repository was never mutated: each mutation is applied in an isolated copy of `src/DCL.Cryptography` and `tests/DCL.Cryptography.Tests` (the CLI project and its tests are removed from the copy), built in Release and run with the default suite. DETECTED = builds, the run printed a total, at least one test failed. BUILD-ERROR, INVALID-RUN, TIMEOUT and NOT-APPLIED never count as detected.

## Runs

| Run | Scope | Baseline (copy, no CLI tests) | Note |
| :--- | :--- | :--- | :--- |
| run 1 | all 294 definitions on the pre-review code | 763 green | stopped by the orchestrator after 73 results because the security-review fixes (F1, F3) changed `EnvelopeCore.cs`; results discarded, not used below |
| run 2 | all 300 definitions on the final library code | 771 green | stopped by the host for low memory after 299 results (N14 missing) |
| run 3 | N14, H07, H19 | 775 green | after `EnvelopeHeaderReasonTests` was added (H07 was a real gap; H19's run-2 result came from an interrupted test host with 246 of 771 tests and was not a real survivor) |
| run 4 | C48, N03, E30, F103, A10, N05 | 779 green | C48 repaired (its first version referenced a buffer that was still null, threw before the call and was a no-op); A10 and N05 repaired (they did not compile); N03 and F103 after `M07MutationGapTests` |

The library source did not change between the start of run 2 and the end of run 4 (only tests and mutation definitions changed), so the merged result describes the final code.

## Final result

| | n |
|---|---|
| mutations | 300 (key schedule K, CBC engine and padding E, header H, envelope core C, AEAD wrapper A, zeroization L, review additions N, security-review fixes F) |
| detected | **271** |
| survived | 29, every one with a written argument in `EQUIVALENT` |
| survived without an argument (test gap) | **0** |
| build error / invalid / timeout / not applied | 0 |

The 29 survivors fall into three different kinds, which must not be read as one:

| Kind | Mutations | Meaning |
| :--- | :--- | :--- |
| Equivalent (13) | E23, E24, E30, E45, H30, H44, C27, C31, C38, C57, C79, N06, N23 | no input reachable through the tested interfaces distinguishes the mutant. E23 and E24 remove the data-independent structure of the padding check: the verdict is the same, only timing differs. **The constant-time property is not tested.** The check runs only after the tag verified, so there is no padding oracle. H44 is unreachable defense in depth (erratum E4) |
| Environment-bound (4) | A02, A03, A04, A05 | the platform supports both AEADs, so hard-wiring `IsSupported = true` cannot be observed here; a platform without ChaCha20-Poly1305 would kill A02, A04, A05 |
| Not observable by design (12) | L05 to L11, C73, C74, A09, C56, N09 | zeroing of stack buffers that hold K_A, K_T, round keys, IV; disposal of the pipeline's pinned round-key copies; two zeroings that the BCL makes redundant (erratum E8); the live-set memory peak (N09). A test would need a seam that exposes key bytes, which the design forbids (erratum E14). **These properties are verified by code review only** |

Mutation score over the mutants that a test can distinguish: 271 / 271 = 100 %. Over all 300 definitions: 271 / 300 = 90.3 %.

## Order of operations (the central M07 requirement)

C48 (inner inverse before the AEAD open), C49 (profile generation from the unauthenticated seed before the open), C50 (K_T before the open), C51 (processing continues after a tag failure), N08 (work buffer acquired before authentication) and C52 (fallback to the other AEAD) are all DETECTED.

## Security-review fixes

F101, F102, F103 (double fetch of salt and seed), F301, F302, F303 (OutOfMemoryException translated): all DETECTED. CLI cancellation (not covered by the library runner, run by hand in a scratch copy, `CliHardeningTests` only): L01 to L06 all DETECTED, L03 only after the per-chunk test was strengthened.

## Commands

```
python -I tools/research/run_mutations_m07.py <repo> x dotnet --check                                   # 52 subset
MUT_ALL=1 python -I tools/research/run_mutations_m07.py <repo> x dotnet --check                         # 300, each applies exactly once
MUT_ALL=1 python -I tools/research/run_mutations_m07.py <repo> <work> <dotnet.exe> <results> --workers 6
MUT_ALL=1 MUT_ONLY=C48,N03 python -I tools/research/run_mutations_m07.py ...                           # chosen mutants
```
`DOTNET_ROOT` must point at the SDK (here `C:\Users\<user>\.dotnet`). Note for Windows: an id list produced by Python on the console ends lines with CR; strip it before passing `MUT_ONLY` (this cost one run).
