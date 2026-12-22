# M06 mutation testing summary (M07 re-run after audit D-10)

Tool: `tools/research/run_mutations_m06.py` (standard library only; pattern of `run_mutations_m04/m05.py`). Raw log: `m06_mutations_log.txt`.
All mutations were applied inside scratch copies of the tree (no .git, bin, obj, TestResults); the real project was never modified.

## Method
1. Copy the tree 3 times; build and run the unmutated copy: the baseline must be green (M07 tree: 574 tests, 564 pass, 10 skipped; the earlier final tree had 566 tests, 556 pass, 10 skipped).
2. For each mutation: apply ONE textual change (the old text must occur exactly once; `--check` verifies this), `dotnet build -c Release`, then `dotnet test -c Release --no-build` from `tests/DCL.Cryptography.Tests`, restore the file.
3. DETECTED = builds, the run printed a total, at least one test failed. BUILD-ERROR / INVALID-RUN / TIMEOUT / NOT-APPLIED never count as detected.
4. A survivor is EQUIVALENT only with a written argument (below); otherwise it is a TEST GAP.

## Final result (default suite, 574 tests; M07 re-run of all 95 mutations)
| | n |
|---|---|
| mutations | 95 (V01-V36 generator V4 / ProfileLimits / stream cap, C01-C17 column-complete permutation, A01-A37 byte-support analyser and statistics record, N01, N02, N09a, N09b, N10 from the independent review) |
| detected | 90 |
| survived | 5 |
| survived, test gap | 0 |
| survived, equivalent | 5 |
| build error / invalid / timeout / not applied | 0 |

Mutation score excluding equivalents: 90 / 90 = 100 %.

M07 change (audit finding D-10): V14 (catch in `MatchesGeneratedProfile` returns true) had been classified equivalent on the unproved claim that generation cannot throw. `CipherProfileGeneratorV4` now has an internal seam `MatchesGeneratedProfile(profile, Func<byte[], CipherProfile> regenerate)` (public method unchanged, calls it with the real generator); `M06FailClosedTests.cs` (8 tests) injects ProfileGenerationException for each of the 3 `ProfileGenerationFailure` values (result false, one call), shows that other exception types propagate (InvalidOperationException, ArgumentException, OutOfMemoryException), and pins the normal true/false behaviour. V14 is DETECTED (3 failed). V11 (version pre-check dropped) is now DETECTED too, but only through the seam (a test asserts that regeneration is not invoked for a version 3 label); through the public API alone it remains behaviourally equivalent. Previous result: 95 / 88 detected / 7 equivalent on 566 tests.

## History
- First run on the earlier tree (545 tests): 90 mutations, 58 detected at first plus 1 (V27, build error on the first attempt, detected on re-run) = 59, 31 survived (22 test gaps and 9 that were classified as equivalent in the 559-test run). The gaps were closed by the proposed tests (`m06_proposed_tests.cs.txt`, 13 tests, kept for reference; they are superseded by `M06AdditionalTests.cs`, `M06ReviewDTests.cs` and `ByteSupportRealLayerTests.cs` in the real tests directory).
- Reclassification after review: V20 (final `ProfileValidator` call dropped) is NOT equivalent, because the internal `Generate` relies on the validator for the seed length; A17 (unreachable-state skip) is NOT equivalent for a hand-built non-bijective `ByteLayer`. Both are test gaps and are now killed by the new tests in `M06ReviewDTests.cs` (V20 and A17: DETECTED in the final run).
- Final run: every former test gap (V03, V06, V13, V20, V21, V22, V29, V30, V32, C01, C13, C14, A01-A06, A08, A14, A17, A33, A34, A37) and the new N01, N02, N09a, N09b, N10 are DETECTED.

## Equivalent mutants (5), written arguments
- C11 (first instead of last match in the inverse lookup): sigma_c is a permutation of 0..3, exactly one k matches.
- C12 (`count != 1` -> `count > 1`): the 16 counts sum to 16; if none exceeds 1, all equal 1 by pigeonhole.
- A15 (initialisation loop from m = 0): f[0] is written but never read (all later loops start at m = 1).
- A24 (`<=` instead of `<`): equivalent ONLY with respect to `Minimum` (the value). Ties change which optimal chain is stored in parent[], so the reported `Patterns` can differ (still an optimal chain).
- A35 (`best = 2` instead of 1): equivalent ONLY with respect to `Minimum`. `best` seeds the strict-minimum scan; on ties the reported `Patterns` can differ (still an optimal chain).

## Commands
```
python tools/research/run_mutations_m06.py <repo> <work-dir> <path to dotnet.exe> <results-file> --workers 3     # all 95 (DOTNET_ROOT=C:\Users\<user>\.dotnet)
python tools/research/run_mutations_m06.py <repo> x dotnet --check                                                           # every mutation applies exactly once
MUT_ONLY=V13,A04 python tools/research/run_mutations_m06.py ...                                                              # chosen mutants only
```
Inside each copy: `dotnet build -c Release` (in tests/DCL.Cryptography.Tests), then `dotnet test -c Release --no-build`.
