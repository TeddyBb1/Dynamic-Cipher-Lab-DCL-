# M07 security review: key management, DCL encryption engine, authenticated encryption, CLI demonstrator

Status: review of the M07 working tree, 2026-12-22. DCL-128 is an experimental, unaudited research construction; nothing in this review claims that it adds security. The only protection of the envelope is the standard AEAD (AES-256-GCM or ChaCha20-Poly1305 from .NET), keyed by HKDF-SHA-256 from a 32-byte random master key.

Scope: `src/DCL.Cryptography/KeyManagement/DclKeySchedule.cs`, `src/DCL.Cryptography/Encryption/*.cs`, `src/DCL.Cli/*.cs`, checked against KEY_SCHEDULE_SPECIFICATION.md, AEAD_SPECIFICATION.md, ENCRYPTION_ENGINE_SPECIFICATION.md and M07_SPEC_ERRATA.md.

## 1. Method

| Step | Who | What |
| :--- | :--- | :--- |
| Independent code review | reviewer agent that wrote none of the M07 code (read only, no build) | every file in scope, the code it depends on (pipeline, XorRoundKey, generator V4), the three specifications and the errata; findings with file:line and a failure scenario |
| Re-review of the fixes | same reviewer | each fix of F1 to F8, plus a search for defects introduced by the fixes |
| Traceability | separate agent (read only) | 20 functional and security requirements of the M07 task mapped to test methods; found the missing key-schedule cross-check and two partial items |
| Deterministic checks | orchestrator | build (0 warnings), full test suite, Python oracles and cross-checks, mutation testing of the library (`run_mutations_m07.py`, 300 mutations) and of the CLI cancellation logic (6 hand-run mutations), see section 5 |

## 2. Findings and their resolution

Severity scale: CRITICAL (protection broken), MAJOR (protection weakened in a realistic use), MINOR (defect against a stated property, no break of the AEAD guarantee), INFO.

**No CRITICAL or MAJOR finding was reported, in the first review or in the re-review.**

| Id | Severity | Finding | Resolution | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| F1 | MINOR (MAJOR if input becomes shared or file-backed) | Double fetch: after the tag verified, salt and seed were re-read from the caller's span; a concurrent writer of that memory could make the inner layer run under unauthenticated values (about 1/256 chance of a PKCS#7-valid wrong plaintext) | Header copied once into a stack snapshot, parsed against the real length; AAD, K_A salt, nonce, inner salt and seed all from the snapshot | `EnvelopeCore.ParseSnapshot`; `EnvelopeDoubleFetchTests`; mutations F101 to F103; erratum E12 |
| F2 | MINOR | Ctrl+C could not remove a temp file in progress (lock held for the whole write); a Ctrl+C just before the write could leave a plaintext temp file | Writer lock separated from the state lock; cancel request checked per 64 KiB chunk and before the move; the writer scrubs its own file; `CloseForCancel` blocks new writes | `OutputWriter`, `CancelGuard`; `CliHardeningTests`; CLI mutations L01 to L06; erratum E13 |
| F2a | MINOR (found in the re-review) | The handler waited at most 10 s and then exited: on slow media a long flush could outlast it and leave a plaintext temp file | Handler waits without a timeout; only the written bytes are zero-filled | erratum E13; mutation L03, L06 |
| F2b | MINOR (re-review) | Exit code 5 or 130 depending on a thread race | Cancelled write reported as 130 by the main thread too (`CliApp.Cancelled`) | mutation L04 |
| F2c | INFO (re-review) | Per-chunk cancel check not tested | New test `A_cancel_between_chunks_stops_the_write_scrubs_only_the_written_bytes_and_leaves_nothing` | mutation L01 |
| F3 | MINOR | `OutOfMemoryException` translated into `DecryptionFailedException` / `InvalidOperationException`, contrary to erratum E9 (a memory-starved host reported "decryption failed") | Three handlers exclude OOM | `EnvelopeOutOfMemoryTests`; mutations F301 to F303; E9 corrected |
| F4 | MINOR | CLI master-key buffers and the pipeline's subkey copies were unpinned heap arrays (GC relocation could leave unzeroed copies), contrary to KEY_SCHEDULE_SPECIFICATION section 1 | Pinned arrays (`GC.AllocateArray(..., pinned: true)`) | erratum E14 |
| F5 | INFO | Temp file deleted even when this call had not created it; a close failure after the move deleted/reported a finished output | Delete only a file this call created; close errors after the move are ignored | `OutputWriter.WriteNew` |
| F6 | INFO, unverified | On FAT32/exFAT the key file ACL is ignored but reported as applied | Open, documented here; M08 (key handling) | none |
| F7 | INFO | `Environment.Exit` from the Ctrl+C handler skips the main thread's zeroing of key/plaintext arrays | Documented (process ends, OS reclaims pages) | `CancelGuard` comment, E13 |
| F8 | INFO | AES-GCM per-message limit not stated; key-commitment wording imprecise | Documented | erratum E15 |
| F9 | INFO, unverified | `File.Move(overwrite: false)` may not be atomic on every Unix file system | Open; Windows only was tested; M08 cross-platform task | none |
| T1 | gap (traceability) | Key-schedule cross-check of >= 1,000 tuples required by the frozen specification did not exist | Added (1,024 tuples, 4,096 comparisons, 0 mismatches, 21 negative tests) | `crosscheck_m07_keyschedule.py`; erratum E16 |
| T2 | gap (traceability) | Zeroing of the stack buffers holding K_A, K_T and the round keys is not observable by tests | Kept as a code-review property; a seam exposing key bytes would contradict the design | erratum E14 |
| T3 | gap (traceability) | A profile generation or validation failure inside decrypt is covered only through a generic throwing layer; the round-key-count mismatch branch has no direct test | Accepted: the decrypt path regenerates the profile from the authenticated seed (no decoded profile), V4 always gives n = 8; both branches end in the single post-authentication failure | `EnvelopeSpyTests` (any inner exception becomes the constant failure) |
| M1 | observation (mutation testing) | E23, E24: an early exit in the PKCS#7 check is not detected | Functionally equivalent (same verdict); constant time is a code-review property only; the check runs only after the tag verified, so there is no padding oracle | equivalence arguments in `run_mutations_m07.py` |

## 3. Security requirements of the M07 task

| Requirement | Result | Where |
| :--- | :--- | :--- |
| HKDF-SHA-256 from the BCL only, no custom KDF | PASS | `DclKeySchedule` uses `System.Security.Cryptography.HKDF` only; the hand-written HKDF exists only in the Python oracle |
| Deterministic, domain-separated derivation; K_A separate from DCL keys; 8 round keys | PASS | labels `DCL-128/v1/aead`, `/transform`, `/roundkeys`, `/iv` with fixed-width integers; RFC 5869 TC1 to TC3; 9 frozen vectors; 1,024-tuple cross-check |
| Length and parameter validation | PASS | `ArgumentException` naming lengths only; n in 1..256 |
| Cryptographically secure random values | PASS | salt, nonce, seed from `RandomNumberGenerator`, three separate draws; `System.Random` banned by analyzer CA5394 |
| Sensitive memory and best-effort zeroization | PASS with stated limits | stack buffers and explicitly zeroed scratch arrays; pinned key copies (F4); limits in E14 |
| No keys in logs, exceptions or diagnostics | PASS | constant `DecryptionFailedException` message; `ToString` overrides; CLI prints public header fields only |
| AEAD is the outer layer; tag verified before profile decoding, key derivation and DCL inverse | PASS | trace tests (`EnvelopeSpyTests`): `DeriveAeadKey, AeadOpen` then the inner steps; on a tag failure the trace is exactly `DeriveAeadKey, AeadOpen` |
| On auth failure: no data, no inverse, no alternative algorithm, no fallback, temporaries zeroed | PASS | `EnvelopeTests`, `EnvelopeZeroizationTests`, `M07MutationKillTests.C52`, CLI marker scans of the whole sandbox |
| Protection correct with an identity inner layer | PASS | `The_identity_layer_gives_the_same_outcome_for_every_tamper_as_the_DCL_layer` |
| Header authenticated, lengths checked before allocation, truncation rejected, no padding oracle | PASS | AAD = header snapshot (F1); every bit of every header byte flipped; truncation at every length |
| Original files never overwritten or deleted; no plaintext byte after an auth failure | PASS | CLI tests (`Existing_output_is_never_overwritten_by_any_command`, tamper tests scanning for a plaintext marker) |
| Ctrl+C leaves no temp file | PASS after F2/F2a/F2b fixes; a hard kill can still leave one (documented) | E13 |

## 4. Profile diversity is not secrecy

The profile is a deterministic public function of the public 32-byte seed stored in the header. An attacker is assumed to know it. All secrecy rests on the master key. Different profiles per file are a research property of the experimental layer, not a key, a second factor or a security parameter.

## 5. Verification results

See M07_REPORT.md section 5 for the exact commands and counts (build, test suite, oracles, cross-checks, mutation scores). Raw outputs are in the review archive `evidence/`.

## 6. Residual risks (accepted for M07)

- DCL-128 itself is not analysed for differential, linear, algebraic, related-key or side-channel attacks; its table lookups are not constant time. Inside the AEAD this cannot remove protection; it could only add timing exposure to a local observer.
- Metadata (mode, algorithm, seed, salt, nonce, length) is public.
- AES-GCM and ChaCha20-Poly1305 are not key-committing (relevant only for future multi-key or password modes).
- Zeroization is best effort in managed memory; the caller's own key buffer, registers, stack slots and paging are outside the library's control.
- Only Windows x64 (.NET 10.0.12) was tested. ChaCha20-Poly1305 availability depends on the OS crypto library; there is no fallback by design.
- A `kill -9` or power loss can leave a `.dcl-*.tmp` file (with plaintext after a decrypt) in the destination directory.
- The provisional `DCLX` envelope is not the final `.dcl` format (M08).
