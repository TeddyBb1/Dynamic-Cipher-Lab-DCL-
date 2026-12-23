# M10 performance baseline

This baseline was measured before any M10 optimization was used. It checks the figures that M09 reported (M09_REPORT.md, M10_OPTIMIZATION_PROPOSAL.md section 1), using the M09 source.

## 1. Environment and method

| Item | Value |
| :--- | :--- |
| Hardware | Intel Core i7-13650HX (6 performance and 8 efficiency cores, 20 logical processors), one laptop; power and thermal state not controlled |
| Windows | Windows 11 (10.0.26200), NTFS |
| Linux | Ubuntu 22.04.5 under WSL2 on the same machine, ext4 |
| Runtime | .NET 10.0.12, x64, workstation GC, default tiered compilation |
| Build | `Release` (`dotnet build -c Release`) |
| Reference source | `git archive 57c3383`, plus the two M10 benchmark files `tools/DclBench/Program.cs` and `M10Bench.cs`, which use the public API only |
| Benchmark | `DclBench --m10 <csv> [--max-size N] [--budget 20] [--cli <dcl>]` (tools/DclBench/M10Bench.cs) |
| Profiler | `DclBench --profile <csv>` (tools/DclBench/Profiling.cs, unchanged since M09) |

**Method.** Each benchmark run is one process.
- **Cold row:** the first call of the process, 1 KiB in mode 2. It includes JIT compilation and type loading.
- **Warm-up:** 3 s of mixed calls, not recorded.
- **Fixed-cost row:** 51 calls on an empty plaintext.
- **Steady rows:** one untimed call, then one call that counts managed allocation on all threads, then 3 to 21 timed repetitions (as many as fit in about 20 s).
- **Inputs:** fresh random plaintexts and a fresh random key per run; a new container per size and mode. Each container encryption generates a new profile seed, salt and nonce, so repeated calls never process the same degenerate input. The profiler changes the block between calls, which fixes the M09 problem of measuring a constant block.
- **CLI rows:** whole processes (start-up included) on 64 MiB; peak working set = highest value of 1 ms polls.

**Why the warm-up was added.** It was found during M10. Without it, the first small-size rows still ran partly on unoptimized tier-0 code. 64 KiB mode 2 decryption (M10 code) took 6.4 ms in a fresh process and 2.2 ms with `DOTNET_TieredCompilation=0`; 1 MiB rows were not affected (`docs/crypto/data/m10/` and the M10 report). All final rows, reference and M10, come from the version with the warm-up.

## 2. M09 claims checked

| M09 claim | Measured now (reference source) | Verdict |
| :--- | :--- | :--- |
| DCL mode about 0.65 MiB/s | Windows 0.70 to 0.80 MiB/s (64 KiB to 10 MiB, encrypt and decrypt). Linux 0.65 to 0.78 MiB/s. CLI on 64 MiB: 89 s encrypt, 97 s decrypt (one run each, Windows) | Confirmed. The steady-state value is 0.7 to 0.8 MiB/s. M09's 0.65 included cold effects |
| About 23 µs per block | 1 MiB container: 18.6 µs encrypt and 20.1 µs decrypt per block. Pipeline: 19.4 µs `Forward` and 18.7 µs `Inverse` (`profile_ref_windows.txt`) | Confirmed in order of magnitude. This run is 15 to 20 % faster than the M09 run on the same machine: run-to-run variation, cause not determined |
| MixColumns is at least 70 % of the time | 8 instances × 1,838 ns = 14.7 µs of 19.4 µs, i.e. 76 % of the pipeline, or 89 % of the summed step times | Confirmed |
| About 0 bytes allocated per block | 0 bytes per pipeline call (100,000 calls). The container allocates only its buffers: 1.03 MiB for a 1 MiB mode 2 encryption | Confirmed |
| AEAD is not the bottleneck | Mode 1 (AES-GCM only): 3.4 ns per block in the profiler, 1.6 to 5 GiB/s in the benchmark. That is about 0.02 % of a mode 2 block | Confirmed |

## 3. Reference figures used for comparison

The full tables are in M10_OPTIMIZATION_RESULTS.md section 2. The raw data, `ref_windows.csv` and `ref_linux.csv`, is in `docs/crypto/data/m10/`.

| Windows, reference | Encrypt | Decrypt |
| :--- | ---: | ---: |
| Mode 2, 1 MiB, in-process median | 0.78 MiB/s | 0.79 MiB/s |
| Mode 2, 10 MiB, in-process (1 repetition) | 0.70 MiB/s | 0.79 MiB/s |
| Mode 2, 64 MiB, CLI process | 89.1 s | 97.0 s |
| Mode 2, fixed cost of a container (0 bytes) | 0.34 ms | 0.32 ms |
| Mode 2, first call in a process (1 KiB) | 31.7 ms | 9.5 ms |
| CLI peak working set, 64 MiB, mode 1 / mode 2 | 217 / 217 MiB | 281 / 282 MiB |

Not measured with the reference source:
- in-process 64 MiB in mode 2 (about 90 s per call);
- the mode 2 CLI on Linux.

Both are covered by the 10 MiB rows and the Windows CLI rows.
