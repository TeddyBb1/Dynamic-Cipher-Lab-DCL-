# M04 research results: S-box quality of generator V1 and V2

All numbers come from `data/m04_*` (raw CSV and summary JSON) produced by `M04ExperimentTests`, and were independently reproduced by the Python oracles (`data/m04_crosscheck.txt`: 2,256 profiles and 16,000 S-boxes compared, 0 mismatches). Seeds: 1,000 public seeds `SHA256("DCL-M03-study-v1" || UInt32BE(i))`, i = 0..999 (the M03 study), and 128 holdout seeds `SHA256("DCL-M04-holdout-v1" || UInt32BE(i))`, i = 0..127, not used to design the construction.

## Reproduction commands (from the repository root, PowerShell)

```text
cd tests/DCL.Cryptography.Tests
$env:DCL_RUN_M04_EXPERIMENTS='1'; $env:DCL_M04_OUT=(Resolve-Path ../../docs/crypto/data).Path
dotnet test -c Release --filter-class "*M04ExperimentTests"
cd ../../tools/research
python -I dcl_sbox_analysis_numpy.py <scratch-dir>      # needs NumPy; writes py_sbox_metrics_v{1,2}.csv (copied to data/m04_py_*)
python -I crosscheck_m04.py ../../docs/crypto/data
python -I dcl_generator_v2_oracle.py                   # the three V2 vectors
```

Columns `rej_c1..rej_c5` of the per-seed CSV: V1 = substitution, permutation, rotation, matrix, 0; V2 = permutation, rotation, mixing matrix, matrix A, matrix B. Latencies are single-run wall-clock measurements on one Windows machine and are indicative only.

## 1. V1 external distributions: reproduced

The external Python results (delta and NL histograms of the 8,000 V1 tables) were reproduced exactly by the C# analyzer **and** by a separate NumPy run; the expected values appear only in assertions of the experiment test, never in the analysis code.

| delta | 10 | 12 | 14 | 16 | 18 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| V1 tables | 3,241 | 4,244 | 485 | 28 | 2 |

| NL | 80 | 82 | 84 | 86 | 88 | 90 | 92 | 94 | 96 | 98 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 tables | 1 | 4 | 22 | 87 | 340 | 1,030 | 2,501 | 3,074 | 925 | 16 |

No discrepancy. 0 of 8,000 V1 tables satisfy delta <= 4 and NL >= 112.

## 2. Controls

| Table | bijective | delta | NL | degree | fixed points | cycles |
| :--- | :-: | ---: | ---: | ---: | ---: | ---: |
| AES | yes | 4 | 112 | 7 | 0 | 5 (2, 27, 59, 81, 87) |
| identity | yes | 256 | 0 | 1 | 256 | 256 |
| identity, entries 0 and 1 swapped | yes | 256 | 0 | 7 | 254 | 255 |

## 3. V1 versus V2 (1,000 seeds, 8,000 S-boxes each)

| Metric | V1 | V2 |
| :--- | :--- | :--- |
| Bijective | 8,000 | 8,000 |
| delta | 10-18 (see above) | **4: 8,000** |
| NL | 80-98 | **112: 8,000** |
| Algebraic degree | 7: 8,000 | 7: 8,000 |
| delta <= 4 and NL >= 112 | 0 | 8,000 |
| Fixed points 0 / 1 / 2 / 3 / 4 / 5 / 6 / 7 | 2,939 / 2,909 / 1,493 / 509 / 124 / 23 / 1 / 2 | 2,934 / 2,903 / 1,517 / 477 / 131 / 32 / 5 / 1 |
| Distinct substitution tables | 8,000 | 8,000 |
| Distinct descriptor sequences (no seed) | 1,000 | 1,000 |
| Distinct full fingerprints | 1,000 | 1,000 |
| Distinct order signatures | 999 | 999 |
| Candidate rejections | matrix 28 (others 0) | mixing matrix 41; binary matrix A 19,707, B 19,679 (about 2.46 rejected candidates per accepted matrix, consistent with an invertibility probability of about 0.289) |
| Stream blocks per profile (mean / max) | 89.79 / 93 | 24.17 / 37 |
| Serialized size | 2,505 bytes | 2,505 bytes |
| Generation latency, mean / p95 | 226 / 239 us | 390 / 488 us |
| Analysis latency per S-box, mean / p95 | 900 / 975 us | 927 / 1,327 us |
| Serialize, deserialize, pipeline, reversibility failures | 0 | 0 |

Observations. The affine construction changes the three invariants exactly as proved (`NONLINEAR_ANALYSIS.md`); it does not change fixed-point statistics, which stay random-permutation-like. The number of fixed points is 0 to 7 and is not controlled. V2 needs fewer stream blocks (fewer shuffled 256-byte tables) but pays for the GF(2) rank computations.

## 4. Holdout (128 seeds, 1,024 S-boxes per version)

V2: delta 4 for 1,024, NL 112 for 1,024, degree 7 for 1,024; 0 round-trip failures; 1,024 distinct tables; 128 distinct profiles and order signatures. V1 on the same seeds: delta 10: 408, 12: 553, 14: 60, 16: 3; NL 82 to 98 (maximum count at 94: 390). The holdout agrees with the study; nothing was tuned against it.

## 5. Diversity and collisions

Among the 8,000 V2 tables of the study there were no table collisions, and 8,000 distinct tables also appeared among the V1 ones. This is a measurement on a small sample. It does not estimate the number of distinct tables, and the parameter count must not be read as a count of S-boxes (see `NONLINEAR_ANALYSIS.md` section 4: parameters map many-to-one onto tables, and tables to effective ciphers).

## 6. Limits of these results

Strong S-box invariants say nothing yet about diffusion, differential or linear trails through the 8 rounds, key schedule, or any attack. The cipher remains experimental and unaudited; it must not protect real data.
