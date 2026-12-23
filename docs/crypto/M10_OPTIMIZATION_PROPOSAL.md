# M10 optimization proposal: DCL-128 throughput

Status: implemented in M10 (M10_REPORT.md, M10_OPTIMIZATION_RESULTS.md); the text below is the M09 proposal, kept unchanged. Priority 1 was implemented with a bit-linear form instead of the two prototypes; it is faster than both. The cipher, the generator and the `.dcl` format do not change: every optimization must give byte-identical output on all existing vectors (M07 engine vectors, M08 container vectors, generator golden vectors).

## 1. Baseline (measured in M09)

Intel Core i7-13650HX, Windows 11, .NET 10.0.12, Release, `DclBench --profile` (`docs/crypto/data/m09/profile_windows.csv`). Medians of 7 timed loops.

| Item | ns per 16-byte block |
| :--- | ---: |
| Container encrypt, mode 2, 1 MiB | 23,310 (about 0.65 MiB/s) |
| Container decrypt, mode 2, 1 MiB | 23,650 |
| Pipeline `Forward`, 8 rounds (40 steps) | 23,055 |
| Pipeline `Inverse`, 8 rounds | 22,473 |
| Container encrypt, mode 1 (AEAD only), 1 MiB | 3.6 |
| Managed allocation per pipeline call | 0 bytes |

Steps, one call on a changing block. Mean over the 8 instances in the profile; the cheap steps carry about 10 to 60 ns of timing-loop overhead.

| Step | ns per call |
| :--- | ---: |
| `MixColumnsGf256` | 1,972 to 2,237 |
| `XorRoundKey`, `SubstituteBytes`, `PermuteBytes`, `RotateWords32` | 5 to 80 each |

**Main bottleneck.** The 8 `MixColumnsGf256` calls take 16 to 18 µs of the 23 µs per block, at least 70 %. The 32 other steps take below 1 µs together. The remaining 4 to 6 µs are not attributed. They are probably also `MixColumnsGf256`: its cost depends on the data, and a fully random state predicts worse than the benchmark's state. Each call does 64 GF(2^8) multiplications with `Gf256.Multiply`, a bit-serial loop that branches on the state byte. That is also data-dependent timing (SECURITY_MODEL.md section 12).

Not bottlenecks: allocation and copying (0 bytes per block, and the CBC loop works in place on stack buffers), the AEAD (3.6 ns per block), and profile generation and the key schedule (a fixed cost per message, measured in M07 and M08).

## 2. Priorities

| # | Change | Measured or estimated effect | Risk |
| ---: | :--- | :--- | :--- |
| 1 | Replace the multiply inside `MixColumnsGf256` | Prototypes in `Profiling.cs`, same output as the library (checked): 16 tables of 256 bytes per matrix, **104 ns** per call (19x); branch-free multiply, **398 ns** (5x) | Tables: secret-dependent table indices, the same cache-timing class the S-box lookups already have. Branch-free: no data-dependent branch or index |
| 2 | Parallel CBC decryption | Inverse of 65,536 independent blocks: 23,862 ns per block on 1 thread, **2,851 ns on 10 threads** (8.4x) | Encryption stays sequential (CBC chaining is fixed by the format). Needs cancellation and zeroization per worker |
| 3 | Remove the per-step interface dispatch and repeated length checks (one sealed round function per profile) | Not measured; bounded by the unattributed 4 to 6 µs, to be measured after #1 | Low; covered by the existing vectors |
| 4 | Combine `PermuteBytes` and `RotateWords32` (byte-aligned in V4) into one byte permutation per round | Below 0.1 µs per block | Low |

Estimate after #1, not measured: the pipeline would fall from 23 µs to about 2.2 to 7.9 µs per block with tables (about 1.9 to 7.1 MiB/s), or to about 5.5 to 10.3 µs with the branch-free multiply (about 1.5 to 2.8 MiB/s). Assumptions: the measured ratios hold, and the other steps take about 1 µs. The range is wide because the unattributed time is not known. Decryption with #2 on top scales with the number of cores.

**Recommendation.** Do #1 with the branch-free multiply first. It removes the largest cost and the data-dependent branches together. Then decide on tables with the measured numbers, and document their timing class if they are chosen. Then do #2 for decryption, then #3.

## 3. Acceptance for M10

- Byte-identical results on every existing vector, plus a differential test of the new `MixColumnsGf256` against the current one on random matrices and states.
- Throughput measured with the same `DclBench --profile` and container benchmarks on the same machine, Windows and Linux, against the M09 baseline above.
- No change of the format, the generator or the key schedule. No claim of constant-time execution without a dedicated measurement; functional equality is not evidence of it.
- Mutation tests on the changed code.

## 4. Out of scope

Generator V5, a new mode of operation, SIMD bit-slicing across blocks (possible later for decryption), and GPU work.
