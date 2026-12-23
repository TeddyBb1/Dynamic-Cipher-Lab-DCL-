# M08 security and correctness review

One independent review by a separate AI agent that had not written the code and worked on copies of the repository. It is not an audit by a human expert. The reference implementation was written by another agent from the specification, without access to the C# code.

**Result:** no critical finding, 1 major, 6 minor, 4 notes. The format, parser, authentication and key handling were found correct. All major and minor findings are fixed; the fixes were checked by tests and by rerunning acceptance, the full suites and the CLI mutants, not by a second review.

## 1. Findings

| # | Severity | Finding | Resolution | Evidence |
| ---: | :--- | :--- | :--- | :--- |
| 1 | Major | Unix `link` fallback: NFS can report a failed `link` that succeeded; the cleanup then zero-filled the published output through the shared inode | After a `link` attempt the temporary name is only removed, never zero-filled | Test with a simulated wrong report; mutant U11 |
| 2 | Minor | A full or closed console turned a finished command into exit 5, or a crash | Status and error lines are best effort; `inspect` still fails, because its text is the result | Test; `/dev/full` run; mutant R02 |
| 3 | Minor | Exit 130 was possible although the output was complete | A signal after publication exits 0 | Rule asserted in `acceptance.py` (36 interrupted runs per system) |
| 4 | Minor | `keygen`, `profile` and `platform --out` had no cancellation handling | All use the guard; `keygen` takes part in the pending-write logic | Tests; mutants R03, R04 |
| 5 | Minor | Out of memory ended in an unhandled exception | Exit 5, constant message | Test; run with an 80 MiB heap limit; mutant R01 |
| 6 | Minor | The CLI examined the container before the key length, unlike the specification | Key read first | Test |
| 7 | Minor | A failed `unlink` after `link` was silent | Warning that names the file, exit 0 | By reading; not provoked |
| 8 | Note | An oversized file was reported by its size, not by the first failing header check | Header judged first | Test; mutant R06 |
| 9 | Note | `/dev/null` is accepted, against a code comment | Comment corrected: it reads as an empty file | |
| 10 | Note | The directory is not flushed after publication | Documented limit (PORTABILITY_REPORT.md section 2) | |
| 11 | Note | EPERM from `renameat2` did not try `link` | It does now | By reading; not provoked |

## 2. Defects found before the review

| Defect | Found by | Resolution |
| :--- | :--- | :--- |
| On Unix, .NET's no-overwrite move is a check followed by a rename (M07 finding F9) | Analysis | Native no-replace operations; race tests; mutants U01, U10 |
| `keygen` did not check that permissions were applied | Analysis; both 9p file systems ignore them | Checked before the key is written; refused by default |
| A growing file or a `/proc` file was read as truncated or empty | Analysis | Refused, exit 5 |
| A legal 64 MiB + 16 payload could decode to more than 64 MiB | Reference author | Rejected as a decryption failure; mutant V08 |
| Duplicate header parser in the CLI | Analysis | Removed; the library parser is the only one |
| Several gaps in the specification | Reference author | Clarified before the freeze |
| Four tests failed by chance in about 1 of 256 runs (random salt, accidentally valid padding), three of them from M07 | A mutant "detected" by an unrelated test | Fixed salt |
| The Linux CLI tests could hang on stale .NET debugger pipes in `/tmp` | A mutation run that did not end | The test helper skips empty files |

## 3. The 29 surviving M07 mutants

| Group | Mutants | State in M08 |
| :--- | :--- | :--- |
| Now detected (10) | L05 to L11, C73, C74, N09 | A test-only observer reports for each named buffer whether it is zero when released. It never receives key bytes |
| Platform-dependent (4) | A02 to A05 | Still open: both algorithms exist on both tested systems. Not equivalent |
| Timing not verified (2) | E23, E24 | Reclassified: M07 called them equivalent. The verdict is the same, the data-independent structure of the padding check is untested. It runs only after authentication. No constant-time claim is made |
| Redundant with .NET here (2) | A09, C56 | The .NET classes had already cleared the buffer in every observed failure. This is not documented behaviour, so the explicit clearing stays |
| Same behaviour (11) | C27, C31, C38, C57, C79, E30, E45, H30, H44, N06, N23 | The written arguments of M07 still hold for the new code |

## 4. Mutation tests of M08

237 mutants: 208 detected, 29 survived, no unexplained survivor (`data/m08/mutations.txt`). This includes 52 CLI mutants (M07 had run six by hand) and 11 Unix mutants run on Linux. Library mutants ran once before the review; the library did not change afterwards. A killer test is any failing test, because the runs stop at the first failure.

New survivors (10): X07, X08, F12 (clearing of arrays local to a command: code review only), W06 (missing flush: only a power failure shows it), I03 (sharing mode), F10 (failed permission query), S01 (exit without waiting for the cleanup: detected by the process-level acceptance, as the reviewer confirmed), F08, C59, V06 (same behaviour, reasons in the file).

## 5. Parser fuzzing

| Run | Cases | Result |
| :--- | ---: | :--- |
| Default suite, fixed seed | 300,000 headers, 20,000 whole containers | Only the documented exceptions; no altered container accepted |
| 60 s, 4 threads, random seeds | 52,666,368 headers | 0 unexpected exceptions, 0 disagreements with an independently written acceptance rule |
| Differential, C# against Python | 100,000 headers | Same reason in every case |

Budget: the header has a fixed size and no loops, recursion or variable fields, so every reason is reached thousands of times in the default run. Limits: the fuzzer is structure-aware but not coverage-guided, and it does not test the .NET cryptography. A header that claims 64 MiB in a 200-byte file is rejected with less than 64 KiB allocated.

## 6. Residual risks

- Key and plaintext bytes can remain in registers, in copies made by the runtime, in the page file or in a crash dump. Ctrl+C ends the process without clearing the arrays of the CLI.
- Best-effort zero-filling does not guarantee erasure on SSDs or journaling file systems.
- AES-GCM and ChaCha20-Poly1305 do not commit to the key; this matters only if a reader tries several keys, which version 1 does not do.
- macOS code has never been executed.
- DCL-128 is unaudited and adds no security.
