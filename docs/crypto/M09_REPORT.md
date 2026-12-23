# M09 report: experimental validation

Status: complete, 2026-12-23. Starting point: 524d6a5 on `feature/crypto-engine`; protocol commit eae9293. Raw data and evidence: `docs/crypto/data/m09/`. No change to Generator V4, the cipher, the key schedule or the `.dcl` format.

## 1. Delivered

- **D-11 fixed.** `decrypt` now creates its temporary file owner-only on every system, as part of the creation call: a protected ACL for the current user on Windows, mode 0600 on Unix. It reads the permissions back through the open handle before the first byte is written, and the published file keeps them. A file system that ignores the request gets no decrypted byte (exit 5) unless `--allow-unprotected` is given; then the command warns. Atomic no-overwrite publication, cancellation handling and the M08 NFS correction are unchanged. No cleanup by file-name pattern was added.
- M09_EXPERIMENTAL_PROTOCOL.md, fixed before the measurements.
- The experiment (`Experiments/M09Characterization.cs`), the independent Python cross-check (`tools/research/m09_crosscheck.py`) and the analysis (`tools/research/m09_analyze.py`). Raw CSV, summary JSON and tables.
- M09_EXPERIMENTAL_RESULTS.md.
- The profiling pass (`DclBench --profile`) and M10_OPTIMIZATION_PROPOSAL.md.

## 2. D-11 in detail

| Before | After |
| :--- | :--- |
| Windows: the decrypted temporary file and the result inherited the directory's ACL | Protected owner-only ACL from creation; the result keeps it |
| Unix: mode 0600 requested, never checked | Requested and read back before writing |
| A file system that ignores permissions received plaintext silently | Refused, exit 5, nothing written; `--allow-unprotected` accepts the risk with a warning |

Evidence:

- 4 new tests: owner-only before the first byte and after publication; refusal and explicit acceptance; cancellation; failure.
- Real file systems: NTFS and ext4 owner-only; 9p `/mnt/c` and the `\\wsl.localhost` share refused, and accepted with the option (`d11_linux.txt`, `d11_windows.txt`).
- Mutation: 9 targeted mutants (D01 to D06 and the updated F02, F03, U05), all detected on Windows or Linux (`mutations_d11_*.txt`).

Residual risk: a hard kill or a power loss can leave the owner-only `.dcl-*.tmp` file, which contains plaintext; zero-filling stays best effort on SSDs and journaling file systems.

## 3. Experimental results (summary)

See M09_EXPERIMENTAL_RESULTS.md.

- At 8 rounds no V4 instance (0 of 320) is flagged by any of the five black-box diagnostics. That is also true of AES-128 (0 of 32). This does not show security.
- Diffusion speed is a property of the profile, not of the key. Full dependency is reached at round 2 in 75 of 160 profiles, but only at round 5 to 7 in 16 profiles. The slowest profile reaches it at round 7 of 8; AES reaches it at round 2 of 10. The integral zero-sum lasts 2 to 6 rounds for V4 and 3 rounds for AES.
- Every diagnostic misses some deliberately broken variant. No black-box test detects the slide variant, and balance misses a fully affine cipher.
- Inconclusive: the cause of the slow profiles. The association with the order of the linear layers is exploratory and incomplete.
- Negative result: the 4-round active S-box guarantee (M06 data) and the diffusion speed both vary strongly with the drawn profile. The worst profiles have little diagnostic margin at 8 rounds.

## 4. Verification

| Check | Result |
| :--- | :--- |
| Default suite, Windows 11, final code | 990 tests: 967 passed, 0 failed, 23 skipped |
| Default suite, Ubuntu 22.04 (WSL2), final code | 990 tests: 965 passed, 0 failed, 25 skipped |
| Main experiment, Windows against Linux | byte-identical CSV |
| Python cross-check (7 instances, every round) | identical |
| AES control against FIPS-197 C.1 and .NET AES (32 keys) | identical (default test) |
| Round split against the real 8-round pipeline | identical (default test) |
| Container vectors (`dcl_container_reference.py --check`) | identical |
| `dotnet format --verify-no-changes` | clean apart from line endings |

Generator and container compatibility: covered by the default suite (golden vectors of V1 to V4, M07 engine vectors, M08 container vectors). Every one of them passes.

## 5. Defects found and corrected

| Defect | Found by | Correction |
| :--- | :--- | :--- |
| D-11: decrypted data with inherited permissions on Windows; requested permissions never checked | Given finding, then confirmed in the code | Section 2 |
| The first per-step benchmark reported `MixColumnsGf256` at 28 ns instead of about 2,000 ns: the benchmark reused a block that became degenerate | The step sum did not explain the pipeline time | The benchmark changes the block between calls; both numbers are explained in the proposal |
| The allocation check of the test harness failed once in about 12 Linux runs (8,136 bytes in one window, under 2 bytes per call; the runtime, not the library) | Final Linux suite | The check repeats its window up to 3 times and fails only if all 3 allocate. A temporary allocating mutant is still detected (2,880,000 bytes in all 3 windows) |
| Mutants F02, F03, U05 and U06 no longer matched the changed code | `run_mutations_m08.py --check` | Rewritten for the new code; U06 is replaced by D04 |

## 6. Performance baseline for M10

`MixColumnsGf256` takes at least 70 % of the 23 µs per block, because of its bit-serial, branching GF(2^8) multiply. Allocation per block is 0. The AEAD costs 3.6 ns per block. Two prototypes give the same output as the library: one is 19 times faster per `MixColumns` call, the other 5 times. CBC decryption of independent blocks ran 8.4 times faster on 10 threads. Priorities: M10_OPTIMIZATION_PROPOSAL.md.

## 7. Limitations

- Black-box statistics on 160 profiles; small biases are not detectable at the chosen sizes. The weakened variants show blind spots, not attack resistance.
- The active S-box bounds are reused from M06 (16 profiles); they were not computed for the M09 profiles.
- One hardware platform; Linux only in WSL2; macOS not tested (as in M08).
- The M10 throughput figures after optimization are estimates.
- DCL-128 remains experimental. Confidentiality and integrity come only from the AEAD.

## 8. Resources

Time: about 40 minutes of work, from 10:32 to 11:12 local time. Compute: the main experiment took 44 s, the pilot 1.7 s, profiling 3 minutes, the 9 targeted mutants about 5 minutes. No agent was used, so delegated tokens are 0. The token count of the main session is not available.
