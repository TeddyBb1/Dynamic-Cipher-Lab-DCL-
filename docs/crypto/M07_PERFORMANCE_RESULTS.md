# M07 performance results (DCL envelope, provisional)

All numbers below are produced by `tools/DclBench` (Release, single thread) and are copied verbatim from `docs/crypto/data/m07_performance_raw.csv`. Cells show `median (min-max) ms; MiB/s of the median`.

## Statement on cost versus security

The extra computation of the experimental DCL-128 inner layer (mode 2) is a cost, not a security gain. The standard AEAD (AES-256-GCM or ChaCha20-Poly1305) alone provides all confidentiality and integrity guarantees of the envelope (SECURITY_MODEL.md, AEAD_SPECIFICATION.md). A slower mode 2 must not be read as stronger; no security claim is derived from any timing in this document.

## Machine

| Item | Value |
|---|---|
| CPU | 13th Gen Intel(R) Core(TM) i7-13650HX |
| Physical cores | 14 |
| Logical processors | 20 |
| OS | Microsoft Windows 10.0.26200 (X64) |
| Runtime | .NET 10.0.12 |
| Build | Release (a Debug build refuses to run) |
| Threads | single (the library and the benchmark are sequential) |
| AesGcm / ChaCha20Poly1305 supported | True / True |
| Hardware AES (x86 AES-NI / Arm AES) | True / False |
| Run date (UTC) | 2026-12-19 14:19 |

## Method

- Timer: `Stopwatch.GetTimestamp`; warm-up calls (two before the 21-repetition operations, one before the 7-repetition ones), a forced `GC.Collect()`, then 21 repetitions for 0 B to 64 KiB operations and 7 repetitions for 1 MiB and 10 MiB. Median, minimum and maximum are reported; MiB/s is `size / median`.
- Every encrypt operation is a whole call on `byte[]` input and output through the public `DclEnvelope` facade (plaintext random, key random, fresh salt, nonce and profile seed in every call). CORRECTION: the decrypt rows of the original run decrypt ONE pre-built envelope repeatedly (one salt, nonce and profile seed for all repetitions); only encrypt and the end-to-end rows use fresh values in every call. Decrypt timings are therefore the cost of decrypting one fixed envelope (a mode-2 decrypt regenerates the profile from the seed in every call, so the work is the same, but caches and branch predictors see identical input every time) and are not a rotation over distinct envelopes. Nothing internal is called and `InternalsVisibleTo` is not changed.
- The HKDF calls are internal and are not timed. What is reported in section 2 is the mode-2 fixed overhead excluding profile generation (pipeline construction, HKDF calls, one block): the fixed cost of a 0-byte envelope, mode 2 minus mode 1, minus one profile generation. It is NOT a key-derivation figure; it is an upper bound of the derivation (K_A is derived in both modes, K_T, 8 round keys and the IV only in mode 2).
- The CBC transform rows run a bench-local CBC loop (same chaining as `DclCbcEngine`: XOR with the chain, `pipeline.Forward`; the inverse is `pipeline.Inverse` then XOR) over the public `ExperimentalTransformationPipeline` with a freshly generated profile and random subkeys: transform only, no padding, no AEAD.
- Memory: for each size, one call after a warm-up is wrapped by `GC.GetAllocatedBytesForCurrentThread` (managed bytes allocated by this thread, including the output array and the pooled scratch the first time the pool grows) and by the delta of `Process.PeakWorkingSet64`. The peak working set is monotonic over the process life and sizes run in ascending order, so a delta of 0 only means that an earlier, larger-or-equal footprint already set the peak.

## 1. Profile generation (CipherProfileGeneratorV4.GenerateFresh)

| Operation | Result |
|---|---|
| per profile (21 repetitions) | 0.796 (0.635-1.242) ms |

## 2. Fixed cost of a 0-byte envelope and mode-2 fixed overhead excluding profile generation

| Operation | median (min-max) ms, 51 repetitions |
|---|---|
| encrypt mode1(AEAD only) AES-256-GCM | 0.0029 (0.0027-0.0342) * |
| decrypt mode1(AEAD only) AES-256-GCM | 0.0028 (0.0026-0.0714) * |
| encrypt mode1(AEAD only) ChaCha20-Poly1305 | 0.0037 (0.0034-0.0353) * |
| decrypt mode1(AEAD only) ChaCha20-Poly1305 | 0.0027 (0.0024-0.0399) * |
| encrypt mode2(DCL+AEAD) AES-256-GCM | 1.0938 (1.0132-1.4341) |
| decrypt mode2(DCL+AEAD) AES-256-GCM | 1.3466 (0.9505-1.8024) |
| encrypt mode2(DCL+AEAD) ChaCha20-Poly1305 | 1.1842 (1.0161-1.7822) |
| decrypt mode2(DCL+AEAD) ChaCha20-Poly1305 | 1.4926 (0.9982-2.5926) * |

| Direction | AEAD | mode 2 - mode 1 (ms) | minus profile generation (ms) = mode-2 fixed overhead excluding profile generation (pipeline construction, HKDF calls, one block) |
|---|---|---|---|
| encrypt | AES-256-GCM | 1.0909 | 0.2946 |
| decrypt | AES-256-GCM | 1.3438 | 0.5475 |
| encrypt | ChaCha20-Poly1305 | 1.1805 | 0.3842 |
| decrypt | ChaCha20-Poly1305 | 1.4899 | 0.6936 |

A value near or below zero in the last column means this overhead is below the noise of the median difference; the profile generation dominates the fixed cost of mode 2.

## 2b. Key derivation measured directly (added 2026-12-22)

The benchmark tool sees only the public API, so the internal `DclKeySchedule` is timed by the gated test `KeyScheduleTimingDump` (Release, `DCL_M07_KS_TIMING=<csv>`, 200 warm-up calls, 2,001 timed calls per row, idle machine). Raw: `data/m07_keyschedule_timing.csv`.

| Operation | median (min-max) microseconds |
|---|---|
| DeriveAeadKey (K_A: HKDF Extract + Expand) | 1.0 (0.9-10.2) |
| DeriveTransformKey (K_T: HKDF Extract + Expand) | 1.1 (0.9-14.5) |
| DeriveRoundKeys, n = 8 (8 HKDF-Expand) | 5.2 (4.7-44.6) |
| DeriveIv (1 HKDF-Expand) | 0.8 (0.7-53.6) |
| full mode-2 schedule (K_A, K_T, 8 round keys, IV) | 8.0 (7.4-1746.8) |

The whole key schedule costs about 8 microseconds, about 1 % of one profile generation (0.6 to 0.8 ms) and negligible against the DCL transformation of any non-empty input. This replaces the upper bound of section 2, which mixed derivation with pipeline construction.

## 3. DCL-128 CBC transform alone

| Size | forward | inverse |
|---|---|---|
| 1 KiB | 2.333 (2.115-2.724); 0.42 MiB/s | 2.367 (2.165-6.942) *; 0.41 MiB/s |
| 64 KiB | 82.952 (77.594-101.134); 0.75 MiB/s | 101.184 (94.104-118.751); 0.62 MiB/s |
| 1 MiB | 1551.328 (1482.728-1941.885); 0.64 MiB/s | 1519.462 (1468.550-1560.313); 0.66 MiB/s |
| 10 MiB | 14997.304 (14743.071-15388.670); 0.67 MiB/s | 14926.209 (14416.507-15162.703); 0.67 MiB/s |

## 4. AEAD alone (mode 1)

| Size | AES-256-GCM encrypt | AES-256-GCM decrypt | ChaCha20-Poly1305 encrypt | ChaCha20-Poly1305 decrypt |
|---|---|---|---|---|
| 1 KiB | 0.011 (0.010-0.044) *; 87.19 MiB/s | 0.005 (0.005-0.045) *; 187.80 MiB/s | 0.007 (0.007-0.035) *; 131.97 MiB/s | 0.008 (0.006-0.101) *; 128.50 MiB/s |
| 64 KiB | 0.034 (0.030-0.067) *; 1838.24 MiB/s | 0.035 (0.033-0.058); 1775.57 MiB/s | 0.186 (0.183-0.203); 335.30 MiB/s | 0.187 (0.185-0.219); 334.58 MiB/s |
| 1 MiB | 0.323 (0.300-0.334); 3092.15 MiB/s | 0.417 (0.413-0.469); 2397.51 MiB/s | 2.161 (2.062-2.510); 462.75 MiB/s | 2.893 (2.240-4.019); 345.67 MiB/s |
| 10 MiB | 6.127 (5.480-6.792); 1632.25 MiB/s | 9.764 (7.548-11.665); 1024.20 MiB/s | 30.728 (28.556-32.589); 325.43 MiB/s | 31.797 (28.033-34.305); 314.49 MiB/s |

## 5. DCL-128 inside AEAD (mode 2)

| Size | AES-256-GCM encrypt | AES-256-GCM decrypt | ChaCha20-Poly1305 encrypt | ChaCha20-Poly1305 decrypt |
|---|---|---|---|---|
| 1 KiB | 3.730 (3.293-8.523) *; 0.26 MiB/s | 2.881 (2.491-3.706); 0.34 MiB/s | 2.263 (2.028-3.588); 0.43 MiB/s | 1.992 (1.909-2.247); 0.49 MiB/s |
| 64 KiB | 98.798 (86.707-105.138); 0.63 MiB/s | 101.123 (87.917-107.293); 0.62 MiB/s | 100.993 (88.922-114.070); 0.62 MiB/s | 115.287 (102.611-146.697); 0.54 MiB/s |
| 1 MiB | 1584.867 (1547.453-1612.943); 0.63 MiB/s | 1595.237 (1566.124-1968.291); 0.63 MiB/s | 1584.740 (1548.754-1602.207); 0.63 MiB/s | 1657.092 (1578.615-1966.342); 0.60 MiB/s |
| 10 MiB | 16052.795 (15569.118-17727.755); 0.62 MiB/s | 15777.504 (15539.099-16689.245); 0.63 MiB/s | 15899.981 (15681.325-16138.114); 0.63 MiB/s | 16252.758 (15756.111-18251.620); 0.62 MiB/s |

## 6. End to end, byte[] to byte[] (encrypt then decrypt)

| Size | mode 2 + AES-256-GCM (CLI defaults) | mode 1 + AES-256-GCM |
|---|---|---|
| 1 KiB | 4.884 (4.197-5.801); 0.20 MiB/s | 0.007 (0.007-0.076) *; 133.78 MiB/s |
| 64 KiB | 198.409 (183.791-320.651); 0.32 MiB/s | 0.084 (0.029-0.158) *; 742.28 MiB/s |
| 1 MiB | 3392.263 (3297.450-3850.893); 0.29 MiB/s | 0.835 (0.597-1.019); 1197.75 MiB/s |
| 10 MiB | 63840.723 (32397.280-72576.647) *; 0.16 MiB/s | 27.121 (12.930-39.194) *; 368.72 MiB/s |

MiB/s in this table is plaintext size divided by the time of one encrypt plus one decrypt.

## 7. Memory (AES-256-GCM)

| Size | Operation | Managed bytes allocated by the thread | PeakWorkingSet64 delta (bytes) |
|---|---|---|---|
| 1 KiB | encrypt mode1(AEAD only) AES-256-GCM | 1968 | 65536 |
| 1 KiB | decrypt mode1(AEAD only) AES-256-GCM | 1856 | 0 |
| 1 KiB | encrypt mode2(DCL+AEAD) AES-256-GCM | 37888 | 0 |
| 1 KiB | decrypt mode2(DCL+AEAD) AES-256-GCM | 37760 | 0 |
| 64 KiB | encrypt mode1(AEAD only) AES-256-GCM | 66480 | 0 |
| 64 KiB | decrypt mode1(AEAD only) AES-256-GCM | 66368 | 0 |
| 64 KiB | encrypt mode2(DCL+AEAD) AES-256-GCM | 100096 | 102400 |
| 64 KiB | decrypt mode2(DCL+AEAD) AES-256-GCM | 99968 | 0 |
| 1 MiB | encrypt mode1(AEAD only) AES-256-GCM | 1049520 | 856064 |
| 1 MiB | decrypt mode1(AEAD only) AES-256-GCM | 1049408 | 0 |
| 1 MiB | encrypt mode2(DCL+AEAD) AES-256-GCM | 1083136 | 888832 |
| 1 MiB | decrypt mode2(DCL+AEAD) AES-256-GCM | 1083008 | 16384 |
| 10 MiB | encrypt mode1(AEAD only) AES-256-GCM | 10486704 | 1814528 |
| 10 MiB | decrypt mode1(AEAD only) AES-256-GCM | 10486592 | 0 |
| 10 MiB | encrypt mode2(DCL+AEAD) AES-256-GCM | 10520360 | 0 |
| 10 MiB | decrypt mode2(DCL+AEAD) AES-256-GCM | 10520192 | 0 |

## 8. AEAD alone versus DCL-128 inside AEAD

Ratio is median(mode 2) / median(mode 1); overhead is the absolute difference of the medians. Both are cost figures only.

| Size | AEAD | Direction | mode 1 median (ms) | mode 2 median (ms) | ratio | absolute overhead (ms) |
|---|---|---|---|---|---|---|
| 1 KiB | AES-256-GCM | encrypt | 0.011 | 3.730 | 333.1x | 3.719 |
| 1 KiB | AES-256-GCM | decrypt | 0.005 | 2.881 | 554.1x | 2.876 |
| 1 KiB | ChaCha20-Poly1305 | encrypt | 0.007 | 2.263 | 305.7x | 2.255 |
| 1 KiB | ChaCha20-Poly1305 | decrypt | 0.008 | 1.992 | 262.0x | 1.984 |
| 64 KiB | AES-256-GCM | encrypt | 0.034 | 98.798 | 2905.8x | 98.764 |
| 64 KiB | AES-256-GCM | decrypt | 0.035 | 101.123 | 2872.8x | 101.087 |
| 64 KiB | ChaCha20-Poly1305 | encrypt | 0.186 | 100.993 | 541.8x | 100.806 |
| 64 KiB | ChaCha20-Poly1305 | decrypt | 0.187 | 115.287 | 617.2x | 115.100 |
| 1 MiB | AES-256-GCM | encrypt | 0.323 | 1584.867 | 4900.6x | 1584.543 |
| 1 MiB | AES-256-GCM | decrypt | 0.417 | 1595.237 | 3824.6x | 1594.820 |
| 1 MiB | ChaCha20-Poly1305 | encrypt | 2.161 | 1584.740 | 733.3x | 1582.579 |
| 1 MiB | ChaCha20-Poly1305 | decrypt | 2.893 | 1657.092 | 572.8x | 1654.199 |
| 10 MiB | AES-256-GCM | encrypt | 6.127 | 16052.795 | 2620.2x | 16046.668 |
| 10 MiB | AES-256-GCM | decrypt | 9.764 | 15777.504 | 1615.9x | 15767.740 |
| 10 MiB | ChaCha20-Poly1305 | encrypt | 30.728 | 15899.981 | 517.4x | 15869.252 |
| 10 MiB | ChaCha20-Poly1305 | decrypt | 31.797 | 16252.758 | 511.1x | 16220.961 |

## 9. Re-check on the final M07 code (2026-12-22, `DclBench --quick`)

The full run above (2026-12-19) was made before the security-review fixes. Those fixes do not touch the transformation loop or the AEAD calls: one 90-byte header copy per decrypt, exception filters, and pinned 16-byte subkey copies. The full 10 MiB run (about 35 minutes) was therefore not repeated. Instead, `--quick` (0 B, 1 KiB, 64 KiB, all sections) was run on the final code on an idle machine. Raw: `data/m07_performance_quick_2026-12-22.csv`; row-by-row ratios in the review archive (`evidence/m07_bench_quick_vs_2026-12-19.txt`).

| Row (median) | 2026-12-19 | 2026-12-22 | new / old |
|---|---|---|---|
| profile generation | 0.796 ms | 0.607 ms | 0.76 |
| mode 2 + AES-256-GCM encrypt, 64 KiB | 98.8 ms | 94.2 ms | 0.95 |
| mode 2 + AES-256-GCM decrypt, 64 KiB | 101.1 ms | 94.4 ms | 0.93 |
| mode 2 + ChaCha20-Poly1305 decrypt, 64 KiB | 115.3 ms | 87.4 ms | 0.76 |
| DCL CBC forward, 64 KiB | 83.0 ms | 77.8 ms | 0.94 |
| end to end mode 2, 64 KiB | 198.4 ms | 183.5 ms | 0.92 |
| AES-256-GCM encrypt (mode 1), 64 KiB | 0.034 ms | 0.036 ms | 1.06 |

No regression: every DCL row of the final code is within the run-to-run spread of the earlier run, or faster. Microsecond-scale AEAD rows vary by up to 4x between runs (timer resolution and caches) and are noise. The 10 MiB end-to-end row of section 6 is still the contaminated one; use its minimum (32.4 s, about 0.31 MiB/s), which matches the sum of the separately measured encrypt and decrypt (about 16 s each).

## Limits of this measurement

- One machine, one run, one process; no isolation of the CPU, no fixed frequency, background load not controlled. Treat differences below roughly 10 percent of a median as noise (compare min and max).
- Allocation counts cover the calling thread only. The working-set delta is coarse (OS page granularity, monotonic peak) and is not a precise per-call memory cost.
- File and disk IO of the CLI are not included; the figures are `byte[]` to `byte[]`.
- The mode-2 fixed overhead is obtained by subtraction through the public API; the HKDF cost alone was NOT measured directly in this run (a direct timing of 10 HKDF operations through the BCL `HKDF` class, as a bench-only reproduction of the key schedule, is a pending improvement of `tools/DclBench`).
- Provenance and review corrections: all numbers and `data/m07_performance_raw.csv` come from the original run (2026-12-19 14:19 UTC); they were not regenerated after the review. The wording of the decrypt method, of the derivation column and of the noisy rows was corrected by hand in this file, so the file is no longer a verbatim output of the generator (the line about the 10 MiB end-to-end row below was also added by hand); regenerating would overwrite these corrections until the generator is updated. A cell marked `*` has max/min above 2 (the machine was shared during part of the row): prefer the minimum there. Not done: time-based warm-up and core pinning (B3), run id in the CSV, counting of pooled buffers in the memory table (the pooled scratch arrays rented from `ArrayPool` are not part of the allocated-bytes figure).
- Throughput of the DCL layer depends on the generated profile (the 40 transformations differ between profiles); each size used its own fresh profile, so run-to-run variation also contains profile variation.
- The 10 MiB end-to-end mode 2 row has a median (63.8 s) about twice its minimum (32.4 s) although encrypt and decrypt measured separately take about 16 s each: other processes were using the machine during part of that row (the host was shared with other work). Use the minimum for that row; see min and max in section 5 for the spread of the separate rows.
- Nothing here measures security. A slower or faster path says nothing about strength.
