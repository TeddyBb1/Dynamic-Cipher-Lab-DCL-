# M08 report: `.dcl` container and portability

Status: complete, 2026-12-23. Starting point: 69e100b on `feature/crypto-engine`. Raw evidence: `docs/crypto/data/m08/`.

## 1. Delivered

- `.dcl` format version 1, frozen: DCL_CONTAINER_SPECIFICATION.md.
- Reader and writer in the library (`DclContainer`), replacing the provisional `DCLX` envelope. In the code `Envelope*` became `Container*`; the `DCLX` reader was removed.
- CLI `dcl keygen, encrypt, decrypt, verify, inspect` (also `profile`, `platform`): CLI_GUIDE.md.
- Independent Python reference and 110 canonical vectors (28 valid, 82 invalid).
- PORTABILITY_REPORT.md, M08_SECURITY_REVIEW.md, M09_RESEARCH_PROPOSAL.md; `tools/m08/` (acceptance and mutation runners).

Decisions and reasons: specification section 10, ADR-039, ADR-040.

## 2. Baseline

The M07 suite passed before any change (939 tests: 924 passed, 15 skipped). It covers Generator V4, compatibility of V1 to V3, the HKDF key schedule, both AEADs, the reversible engine and authentication before the inverse. D-09 and D-10: taken from the M07 report and the green suite; the Python tests of the M06 cross-check were not rerun.

## 3. Acceptance criteria

| Criterion | Result | Evidence |
| :--- | :--- | :--- |
| Format frozen and versioned | Met | Specification |
| Reader and writer functional | Met | Suites, vectors |
| Vectors reproducible | Met | `--check` identical; C# writes the same bytes |
| Full CLI workflow | Met | 52 round trips per system (13 files, 2 modes, 2 algorithms) with real processes |
| Hashes match | Met | JPEG, PNG, PDF, ZIP, text, binary, 0, 1, 15, 16, 17 bytes, 1 MiB, 10 MiB; 64 MiB in standard mode on both systems, in mode `dcl` on Windows |
| Invalid containers rejected | Met | 82 vectors, fuzzing |
| No output on authentication failure | Met | Checked for every small file, mode and algorithm |
| No accidental overwrite | Met | Race tests, acceptance |
| Parsing bounded and fuzzed | Met | M08_SECURITY_REVIEW.md section 5 |
| Regression and generator compatibility | Met | Final suites |
| Platform limits documented | Met | PORTABILITY_REPORT.md |
| No open critical or major finding | Met | M08_SECURITY_REVIEW.md |

## 4. Tests on the final code

| Run | Total | Passed | Failed | Skipped |
| :--- | ---: | ---: | ---: | ---: |
| Default suite, Windows | 983 | 961 | 0 | 22 |
| Default suite, Ubuntu (WSL2) | 983 | 959 | 0 | 24 |
| Acceptance, Windows | 646 checks | 646 | 0 | |
| Acceptance, Ubuntu | 647 checks | 647 | 0 | |

Skipped: long historical experiments, opt-in large and fuzz runs, and tests for the other operating system. The opt-in large tests, the 60 s fuzzing and the differential fuzzing were run separately on Windows and passed. `dotnet format` reports only line endings; no known vulnerable package.

## 5. Performance

Intel Core i7-13650HX, 32 GB, Windows 11, .NET 10.0.12, Release. The same program was compiled against M07 (69e100b) and M08 and run alternately, twice each; medians of in-memory calls, AES-256-GCM, no other load started by us. The table shows both runs.

| Operation | M07 | M08 |
| :--- | ---: | ---: |
| Standard, encrypt 1 MiB | 0.24 / 0.28 ms | 0.21 / 0.18 ms |
| Standard, decrypt 1 MiB | 0.38 / 0.44 ms | 0.34 / 0.30 ms |
| Standard, encrypt 64 MiB | 22 / 36 ms | 22 / 24 ms |
| Standard, decrypt 64 MiB | 48 / 69 ms | 58 / 38 ms |
| Experimental, encrypt 1 MiB | 0.66 / 0.51 MiB/s | 0.58 / 0.64 MiB/s |
| Experimental, decrypt 1 MiB | 0.63 / 0.64 MiB/s | 0.56 / 0.64 MiB/s |

No regression is visible; the runs of one version differ as much as the versions do.

- Container overhead: 112 bytes (M07: 106), plus 1 to 16 bytes of padding in mode `dcl`.
- Parsing the header and copying its fields: 45 to 74 ns. Whole call for an empty file in standard mode: 2 to 3 µs.
- Memory allocated for 64 MiB in standard mode: 128 MiB to encrypt, 192 MiB to decrypt, the same as M07.
- Whole CLI process in standard mode (median of 5, start-up included): empty file 85 ms, 25 MiB peak; 10 MiB 105 to 111 ms, 61 to 77 MiB; 64 MiB 203 to 220 ms, 217 to 281 MiB. The peak is polled every millisecond and can miss short spikes.
- 64 MiB in mode `dcl`: 100 s to encrypt, 105 s to decrypt.

## 6. Limitations

- macOS, ARM64, musl, FAT, exFAT, SMB and NFS were not tested. Linux was tested only in WSL2.
- 64 MiB per file, whole message in memory. Proposal for larger files: M09_RESEARCH_PROPOSAL.md section 4.
- File size, mode, algorithm and versions are visible.
- No password input, key commitment, sender identity or replay protection.
- The unsupported-algorithm path is tested by simulation only.
- Mode `dcl` is slow and adds no security.

## 7. Sensitive information

The current files contain no user name, e-mail address, password or real key; vectors use synthetic keys. In the history, `docs/crypto/data/m06_mutations_summary.md` line 40 of commit 739899a contains a path with the Windows user name. It is not in the current version of the file. Removing it needs a history rewrite, which requires the owner's approval, and should be decided before the branch is pushed. **Resolved for v1.0.0:** the published history was prepared without it ([HISTORY.md](../HISTORY.md)).

## 8. Resources

Elapsed time about 1 h 20 min. One additional producer (the Python reference: 93,001 tokens, 161 s) and one independent reviewer (188,689 tokens, 332 s), as reported by the platform. The token count of the main session is not available.
