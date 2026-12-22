# M07 report: key management, encryption engine and authenticated encryption

Status: functional milestone, 2026-12-22, local commits only (no push, no merge). Generator V4 is the experimental basis; V5 was not started. DCL-128 is an experimental, unaudited construction: it adds **no** security. Confidentiality and integrity come only from AES-256-GCM or ChaCha20-Poly1305 (.NET BCL), keyed by HKDF-SHA-256 from a 32-byte random master key. Profile diversity is not secrecy: the profile is a public function of a public seed.

## 0. Closure of M05 and M06 (checkpoint commit `739899a`)

| Item | Result | Evidence |
| :--- | :--- | :--- |
| D-09 `crosscheck_m06_windows.py` | Validates the generator version (exactly 4) per row, the exact design key sets (3,696 Python, 896 C#), duplicates, surplus, missing rows, malformed identifiers, chains and the lemma floor. 43 negative tests, including version 999 (all rows and single rows, both files) and removal of the 2,800 study rows | `tools/research/test_crosscheck_m06_windows.py`: 43 OK; cross-check: 896 == Python, 0 mismatches |
| D-10 mutation V14 | Internal seam `MatchesGeneratedProfile(profile, regenerate)`; `M06FailClosedTests` injects `ProfileGenerationException` for all three failure values (result false, one call), shows that other exception types propagate, pins normal behaviour. V14 DETECTED; M06 mutation run: 95 mutations, 90 detected, 5 equivalent with arguments, 0 gaps | `docs/crypto/data/m06_mutations_summary.md`, `m06_mutations_log.txt` |
| M05 final mutation evidence | The raw log of the single 42/42 run on the 518-test M05 tree existed only in a scratch directory; it is now `data/m05_mutations_final_rerun.txt` (SHA-256 `adbfffec...f7c217`), and the wrong date in the M05 audit note was corrected. Not re-run (the M05 code did not change) | `M05_REPORT.md` section 9 |
| Checkpoint | M05/M06 research committed separately from M07; the commit's tree was exported and built in isolation: 0 warnings, 574 tests, 564 passed, 0 failed, 10 skipped | commit `739899a` |

## 1. Frozen specification

KEY_SCHEDULE_SPECIFICATION.md, ENCRYPTION_ENGINE_SPECIFICATION.md and AEAD_SPECIFICATION.md (frozen for M07), with the deviations and clarifications in M07_SPEC_ERRATA.md (E1 to E16). The values of the task:

| Value | Definition |
| :--- | :--- |
| Master key `MK` | 32 random bytes, the only secret of the system; no password input in M07 |
| Generator seed | 32 public bytes from `RandomNumberGenerator`, in the header (authenticated); never derived from or used as key material |
| Salt | 32 public random bytes per container (authenticated) |
| Nonce | 12 public random bytes per container; one AEAD call per derived key |
| `K_A` (AEAD key) | `HKDF(SHA-256, MK, salt, "DCL-128/v1/aead" || mode || aeadId)`, 32 bytes |
| `K_T` (transform key) | `HKDF(SHA-256, MK, salt, "DCL-128/v1/transform")`, only after the tag verified on decrypt |
| Round keys `K[0..7]` | `HKDF-Expand(K_T, "DCL-128/v1/roundkeys" || U16(k) || U16(n), 16)` |
| Inner IV | `HKDF-Expand(K_T, "DCL-128/v1/iv" || U16(n), 16)`, secret, not transmitted |
| Domain separation | distinct fixed-length labels; `v1` = key-schedule version, independent of the generator version (`v4` in the profile stream label) |
| Mechanism versions | key schedule v1, generator V4, envelope `DCLX` version 0 (provisional, not the final `.dcl` of M08), AEAD ids 1 (AES-256-GCM) and 2 (ChaCha20-Poly1305), modes 1 (AEAD only) and 2 (DCL-128 CBC inside AEAD) |
| Lifetime of sensitive data | K_A for one AEAD call; K_T until the round keys and IV are derived; round keys while the pipeline lives; all zeroed in `finally` (best effort, erratum E14) |

## 2. Implementation

| Component | Files |
| :--- | :--- |
| Key management | `src/DCL.Cryptography/KeyManagement/DclKeySchedule.cs` (BCL `HKDF` only, caller-owned spans, lengths and counts validated, no key in any message) |
| DCL encryption engine | `Encryption/DclCbcEngine.cs` (CBC over the V4 pipeline, PKCS#7 always, empty input = one padding block, 64 MiB cap, all-or-nothing, cancellation every 4,096 blocks), `IInnerLayer.cs` (DCL layer and identity layer) |
| Authenticated encryption | `Encryption/AeadCipher.cs` (AesGcm / ChaCha20Poly1305, 16-byte tag, no fallback), `EnvelopeHeader.cs` (canonical 90-byte header), `EnvelopeCore.cs` (normative order, single header snapshot), `DecryptionPolicy.cs` |
| Internal API | `DclEnvelope` (public facade: `GenerateProfile`, `Encrypt`, `Decrypt`, `VerifyAuthentication`), with the key schedule internal |
| CLI demonstrator | `src/DCL.Cli` (`dcl keygen / encrypt / decrypt / verify / info / profile / platform`): read-only inputs, create-only outputs through a temp file and a no-overwrite move, owner-only key files, Ctrl+C removes the temp file (exit 130). Not connected to the GUI |
| Benchmark | `tools/DclBench` |

Decrypt order (verified by trace tests and mutations C48 to C52, N08): parse a header snapshot, policy, derive `K_A` only, AEAD verify and decrypt; only then generate and validate the profile from the authenticated seed, derive `K_T`, round keys and IV, run the CBC inverse, remove padding. On a tag failure: no data, no inverse, no other algorithm, no fallback, scratch zeroed, one constant `DecryptionFailedException`.

## 3. Security review (M07_SECURITY_REVIEW.md)

Independent review plus a re-review of the fixes: **no critical or major finding.** Fixed: F1 double fetch of salt and seed after the tag (now one stack snapshot of the header), F2/F2a/F2b Ctrl+C cleanup and exit code, F3 OutOfMemoryException translated, F4 unpinned key copies, F5 temp-file edge cases. Documented: F6, F7, F8, F9 (INFO).

## 4. Tests added during the closure

`KeyScheduleCrossCheckDump` + `crosscheck_m07_keyschedule.py` (the spec-required cross-check of >= 1,000 tuples did not exist), `EnvelopeDoubleFetchTests`, `EnvelopeOutOfMemoryTests`, `EnvelopeHeaderReasonTests`, `M07MutationGapTests`, three Ctrl+C tests in `CliHardeningTests`, `KeyScheduleTimingDump` (gated timing).

## 5. Verification (actual results, raw files in the archive `evidence/`)

| Check | Result |
| :--- | :--- |
| Release build (library, tests, CLI, bench) | 0 warnings, 0 errors |
| Default test suite | **939 tests, 924 passed, 0 failed, 15 skipped** (gated: M05/M06 experiments, the two 10 MiB DCL-layer cases, the key-schedule dump and timing) |
| Suite with `DCL_RUN_M07_LARGE=1` | **943 tests, 930 passed, 0 failed, 13 skipped** (includes 10 MiB round trips through the DCL layer, library and CLI) |
| `dotnet format --verify-no-changes`; vulnerable packages; `git diff --check` | clean; none; clean |
| RFC 5869 TC1 to TC3 against the BCL HKDF | pass (C#), and against the hand-written oracle HKDF (Python) |
| Key schedule C# vs independent Python oracle | 9 frozen vectors byte for byte; 1,024 tuples, 4,096 comparisons, **0 mismatches**; 21 negative tests + 1 positive control |
| Engine and envelope C# vs oracles | frozen CBC payloads and complete envelopes reproduced byte for byte; oracle rejection matrix equal |
| Oracle self-tests | 18 tests OK; 25 oracle mutants all differ from the frozen vectors |
| AEAD known answers | NIST GCM test cases 15 and 16, RFC 8439 section 2.8.2 |
| Files (CLI corpus) | empty, 1, 15, 16, 17 bytes, text, PNG, PDF, ZIP, random binary, 1 MiB, 10 MiB: SHA-256 of the decrypted file equals the original; originals unchanged (hash and timestamp); two encryptions of the same file differ |
| Tampering | wrong key; every bit of every header byte; every tag and ciphertext byte; truncation at every length; trailing bytes; mode/AEAD downgrade; seed and generator version: all rejected; after an authentication failure no file exists and no plaintext marker appears anywhere in the sandbox |
| Mutation testing, library | 300 mutations: **271 detected, 29 survived, all with written arguments (13 equivalent, 4 environment-bound, 12 not observable by design), 0 test gaps** (`data/m07_mutations_summary.md`) |
| Mutation testing, CLI cancellation | 6 of 6 detected |
| Earlier generators | V1 to V4 frozen reference vectors and M01 golden vectors unchanged; M06 windows cross-check 896/3,696 OK; M05 cross-check negative tests 21 OK |

## 6. Performance (M07_PERFORMANCE_RESULTS.md)

AEAD alone: hundreds of MiB/s to GiB/s (AES-256-GCM with AES-NI, single thread). DCL-128 + AEAD: about 0.6 MiB/s, which is the DCL layer (40 table-driven transformations per 16-byte block). The extra cost is computational and is **not** additional security. Profile generation is about 0.8 ms; the full key schedule is measured directly in M07_PERFORMANCE_RESULTS.md section 2b.

## 7. Acceptance criteria

| Criterion | Met |
| :--- | :--- |
| Key-derivation vectors equal the independent oracle | yes (frozen vectors and 1,024-tuple cross-check) |
| Earlier generators remain compatible | yes |
| Working encrypt/decrypt flow | yes (library and CLI, files up to 10 MiB tested, 64 MiB cap) |
| Decrypted files identical to the originals | yes (SHA-256) |
| Unauthorized changes rejected | yes |
| AEAD verification precedes the DCL inverse | yes (trace tests; mutations C48 to C52, N08 detected) |
| Relevant tests and mutations pass | yes |
| No unresolved critical or major issue | yes (none found; minor ones fixed or documented) |

## 8. Limitations

- No security claim for DCL-128; not cryptanalysed; not constant time.
- Constant time of the padding check, zeroization of stack key buffers and pipeline disposal are verified by code review only (mutation section).
- Windows x64 and .NET 10.0.12 only; Linux and macOS untested (M08).
- Whole-message in memory, 64 MiB cap; provisional `DCLX` envelope.
- One team wrote code, oracles and specifications; the independent oracles and reviewers reduce but do not remove that risk.
- No push, no merge; the GUI is not connected.
