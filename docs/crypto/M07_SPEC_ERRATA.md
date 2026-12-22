# M07 specification errata

The M07 specifications `KEY_SCHEDULE_SPECIFICATION.md`, `AEAD_SPECIFICATION.md` and `ENCRYPTION_ENGINE_SPECIFICATION.md` are frozen. Where the implementation (after the review fixes) differs from them, or where they are silent, the difference is recorded here. The code is the reference for every entry below unless it says otherwise.

## Errata

### E1. Default maximum payload (AEAD_SPECIFICATION.md section 5 step 2; ENCRYPTION_ENGINE_SPECIFICATION.md)

The specification says the default maximum payload is "64 MiB". The code uses `EnvelopeLimits.MaxPayloadLength = 64 MiB + 16` (`DecryptionPolicy.Default.MaxPayloadLength`). The code is right: a mode-2 payload is the padded plaintext, and a 64 MiB plaintext (the legal maximum) pads to 64 MiB + 16, so a limit of exactly 64 MiB would reject a maximal valid mode-2 envelope. Mode 1 payloads are at most 64 MiB (`MaxPlaintextLength`).

### E2. Order of profile generation and K_T (AEAD_SPECIFICATION.md section 5 step 5)

Step 5 lists "derive `K_T`, regenerate and validate the V4 profile". `DclInnerLayer.Decrypt` regenerates and validates the profile first and then derives `K_T`, the round keys and the IV (`BuildPipeline`, because the number of round keys `n` comes from the profile). The same holds on encrypt (profile generated before `K_T`). Both orders run only after the tag verified and use no secret to generate the profile, so the difference is not observable and not security relevant. The trace test (`EnvelopeSpyTests`) pins the implemented order: `GenerateProfile, DeriveTransformKey, DeriveRoundKeys, DeriveIv`.

### E3. Memory bound (ENCRYPTION_ENGINE_SPECIFICATION.md section 2, "peak about 3 x payload ... for 64 MiB about 200 MiB")

Before the review fix the scratch buffers came from `ArrayPool<byte>.Shared`, which rounds a request up to a power of two: 64 MiB + 16 became 128 MiB, and decrypt rented two such buffers before authenticating. The peak for a maximal envelope was about 64 (input) + 128 + 128 + 64 (result) = 384 MiB, and a forged envelope already cost 128 MiB of rented memory before the tag check.

Now (`EnvelopeCore.Acquire`/`Release`): buffers up to 16 MiB are pooled; above that they are exact-size, non-pooled arrays (`GC.AllocateUninitializedArray`) that are zeroed explicitly before release. The decrypt work buffer is acquired only after the tag verified, and the authenticated payload buffer is released before the result array is allocated. Measured (`Peak_allocation_of_a_large_decrypt_stays_within_the_documented_bound`): a decrypt of a 16 MiB + 16 payload allocates exactly 3 x payload (payload scratch, work scratch, result), and an authentication failure rents one payload-sized buffer only (asserted by buffer count). Live-set bound for 64 MiB + 16: input envelope + payload + work = 3 x payload (about 192 MiB) at the inner decrypt, then input + work + result = 3 x payload. The garbage collector may not have reclaimed the released payload array yet, so the committed peak can reach 4 x payload (about 256 MiB). "About 3 x payload" therefore holds for the live set and "about 200 MiB" holds for a maximal envelope only if the collector runs; plan for 256 MiB. Encrypt: plaintext + payload scratch + output = 3 x payload.

### E4. Generator versions in the policy (AEAD_SPECIFICATION.md section 5 step 2; ENCRYPTION_ENGINE_SPECIFICATION.md "V4 only for M07")

`DecryptionPolicy` accepts an `allowedGeneratorVersions` set, but only version 4 exists in M07. The constructor now rejects any other value with `ArgumentException`, so the parameter can only be `{4}`. Consequence: `EnvelopeFormatReason.PolicyGeneratorVersion` is unreachable through the public API (the header parser already rejects every version other than 4, with reason `GeneratorVersion`); the check in `EnvelopeHeader.CheckPolicy` is kept as defense in depth for a future version.

### E5. Policy collections are read-only views

`DecryptionPolicy.AllowedModes`, `AllowedAlgorithms` and `AllowedGeneratorVersions` are `ReadOnlyCollection<T>` views over private copies. Before, they were the private arrays themselves (castable to `T[]` and writable), which contradicted the "immutable" statement.

### E6. Cancellation versus failure (AEAD_SPECIFICATION.md section 5 step 6)

Step 6 says every failure of step 5 throws the same `DecryptionFailedException` and does not mention cancellation. Implemented: an `OperationCanceledException` surfaces as such only when the caller's own token has been cancelled (`token.IsCancellationRequested`); an `OperationCanceledException` raised inside the inner layer without a cancelled caller token (an internal timeout, a linked source) is an inner failure and becomes `DecryptionFailedException` (decrypt) or `InvalidOperationException("The inner layer failed.")` (encrypt). Before the fix every `OperationCanceledException` passed through, which made a post-authentication inner failure distinguishable.

### E7. What "authentication failed" means at the AEAD wrapper

`AeadCipher.Open` returns `false` only for `AuthenticationTagMismatchException` (the BCL distinguishes it from other `CryptographicException`s since .NET 8, for both AES-GCM and ChaCha20-Poly1305). Any other exception zeroes the output span and propagates; in the CLI it is reported as an unexpected failure (exit 5), not as a decryption failure (exit 4). A non-mismatch platform fault cannot be provoked from a test; the mismatch case, the type, and the zeroing of a caller-owned span for every corrupted input (tag, ciphertext, AAD, nonce, key) are tested.

### E8. Zeroization is observed before the pool can clear it

Scratch arrays are zeroed explicitly (`CryptographicOperations.ZeroMemory`) before they are returned to the pool, and `ArrayPool.Return` is called with `clearArray: false`. `EnvelopeContext.BufferObserver` (internal test seam) shows named views at `Auth.Failure`, `Layer.PaddingFailure`, `Decrypt.Failure.work` and every `*.Release.*` point before release. Mutation check (scratch copy of the tree, the real tree was never modified): removing the explicit zero in `Release` fails 9 tests; removing the chain zero in `DclCbcEngine` fails 1; removing the padding-failure zero in `DclInnerLayer` fails 2. Two zeroings are redundant by construction and no test can fail when exactly one of them is removed: `TryAuthenticate`'s zero of the payload after a failed `Open`, and `AeadCipher.Open`'s zero in the tag-mismatch handler (removing either one alone left every test green, which indicates that the BCL AEAD classes already clear the output on a tag mismatch; this was observed, not looked up in the BCL source). They are kept as defense in depth and are not claimed as test-covered.

### E9. Memory exhaustion

`OutOfMemoryException` is deliberately not caught anywhere (the CLI rethrows it; the process ends). Correction after the M07 security review (finding F3): before the fix, the library's own handlers translated it (`EnvelopeCore.Decrypt` after authentication into `DecryptionFailedException`, the two inner-layer handlers of `Encrypt` into `InvalidOperationException`), so a valid envelope on a memory-starved host was reported as "Decryption failed.". All three handlers now exclude `OutOfMemoryException` (`EnvelopeOutOfMemoryTests`, mutations F301 to F303). Input sizes are bounded before allocation (64 MiB plaintext, 64 MiB + 16 + 106 envelope), so OOM is only possible on a host that cannot supply about 256 MiB (see E3).

### E10. CLI header parser

`DCL.Cli.HeaderInfo.Parse` duplicates `EnvelopeHeader.Parse` because the latter is internal to the library and the `info` command must run without a key. Divergence is guarded by `Info_and_verify_accept_and_reject_exactly_what_the_library_header_parser_does_for_every_mutated_header_byte` (every header byte of mode 1 and mode 2 envelopes mutated with four masks, plus truncations and an appended byte: `info`, `verify` and the library agree on accept or reject and on the reason). A malformed envelope is now judged before the platform probe, so it gives exit 3 even when the platform lacks the envelope's algorithm (a well-formed envelope on such a platform gives exit 5).

### E11. CLI file handling (not in the frozen specifications)

Output paths containing `:`, device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without extension), the `\\.\` and `\\?\` namespaces, characters invalid in a file name, a trailing space or dot, or a file name longer than 255 characters are refused with exit 2 before anything is touched. The temp file is `.dcl-<16 hex>.tmp` (hidden and temporary while written, independent of the destination name), written and renamed through one handle; Ctrl+C removes it and exits 130; a hard kill (`kill -9`, power loss) can still leave a `.dcl-*.tmp` file. Key files are created with `CreateNew` and an owner-only protected ACL (Windows) or mode 0600 (Unix) set at creation, written through the same handle.

### E12. Single fetch of the header (AEAD_SPECIFICATION.md section 3 and section 5 step 5; security review F1)

Section 3 says the decryptor passes "the original byte span" as AAD. Before the fix the code read the header from the caller's span several times: once for the AAD and K_A, and again, after the tag verified, for the salt (K_T) and the seed (profile). If the caller's memory changed between the reads (shared or memory-mapped input; the CLI was not affected because it passes a private array), the inner layer ran under values that had never been authenticated. Now `EnvelopeCore` copies the 90 header bytes once into a stack snapshot, parses that snapshot against the real total length, and takes the AAD, K_A's salt, the nonce, the inner salt and the seed from it. Ciphertext and tag are still read from the caller's span, once, by the AEAD call. Test: `EnvelopeDoubleFetchTests` (the caller's salt, nonce and seed are changed after authentication; the inner layer still receives the authenticated values and the plaintext is exact). Mutations F101 to F103.

### E13. Ctrl+C in the CLI (E11; security review F2, F5, F7)

E11's statement "Ctrl+C removes the temp file" was not true before the fix: the writer held its lock for the whole write, so the handler on another thread could only run after the move (complete output, exit 130), and a Ctrl+C just before the write could leave a temp file with plaintext. Now: the handler first closes the writer (no write can start), then asks the write in progress to stop and waits, without a timeout, until the writer has finished (a re-review found that a 10 s limit could expire during a long flush on slow media and leave a plaintext temp file). The writing thread checks the request between 64 KiB chunks and before the final move, zero-fills the bytes it actually wrote and deletes its own temp file (only the writing thread touches the file). A cancelled write is reported by the main thread with exit code 130 (`CliApp.Cancelled`), the same code as the handler's `Environment.Exit`, so the exit code no longer depends on which thread ends the process first. Once the move has happened the output is complete and is kept, and the process still ends with 130. Residual: a write that hangs inside the OS keeps the handler waiting (a second Ctrl+C or a kill ends the process; a kill can leave the temp file). `Environment.Exit` from the handler does not run the main thread's `finally` blocks, so the CLI's key and plaintext arrays are not zeroed at Ctrl+C (the process ends; F7). A temp file is deleted only if this call created it, and a failure to close the handle after the move no longer deletes or reports the finished output (F5). Tests: `CliHardeningTests` (cancel from a second thread, `CloseForCancel`, cancel after the move). The CLI test classes share one xUnit collection because the writer state is process-wide. Mutation testing of the CLI is not part of `run_mutations_m07.py` (library only); six hand-run mutations of the cancellation logic (L01 to L06: per-chunk check, pre-move check, handler not waiting, exit code 5 instead of 130, closed flag ignored, scrub length) are all detected by `CliHardeningTests` (L03 only after the per-chunk test was strengthened to check that the temp file is gone when the handler returns).

### E14. Pinned key copies (KEY_SCHEDULE_SPECIFICATION.md section 1 and 5; security review F4)

The CLI key buffers (`InputFiles.ReadKey`, `KeyFiles.Create`) and the 16-byte subkey copies of `XorRoundKeyTransformation` were ordinary heap arrays, which the garbage collector may relocate before they are zeroed. They are now pinned arrays (`GC.AllocateArray<byte>(n, pinned: true)`). Every other secret is on the stack (K_A, K_T, round keys, IV) or a pooled or exact-size scratch array that holds payload or plaintext (zeroed explicitly). Remaining limits: the caller's own master-key buffer, JIT registers and stack slots, and OS paging. The zeroing of the stack buffers that hold K_A, K_T and the round keys is not observable by a test without a seam that would expose key bytes; it is verified by code review only.

### E15. AES-GCM limits and key commitment (AEAD_SPECIFICATION.md section 7; security review F8)

AES-GCM limits one message to 2^39 - 256 bits (about 64 GiB) and the number of invocations per key; the 64 MiB cap and one AEAD call per derived key satisfy both by a wide margin. ChaCha20-Poly1305 (RFC 8439) allows about 256 GiB per message. Section 7's "one key per container limits the impact" of missing key commitment is imprecise: the real statement is that a ciphertext that opens under two different keys can only be built by someone who knows both master keys, which is irrelevant for a single owner with a random key and relevant for future password or multi-recipient modes (M08).

### E16. Key-schedule cross-check (KEY_SCHEDULE_SPECIFICATION.md section 6 item 3)

The required cross-check of at least 1,000 tuples did not exist at the start of the M07 closure. Now: `KeyScheduleCrossCheckDump` (gated by `DCL_M07_KS_DUMP`) writes 1,024 tuples to `data/m07_keyschedule_cs.csv`; `tools/research/crosscheck_m07_keyschedule.py` re-derives the inputs from the design rule and compares K_A, K_T, all round keys and the IV with the independent oracle (4,096 comparisons, 0 mismatches); `test_crosscheck_m07_keyschedule.py` has 21 negative tests and 1 positive control.

## SECURITY_MODEL.md versus M07 (item i3)

`SECURITY_MODEL.md` (M01 baseline, format version 1, generator version 1) is stale in these points; the M07 interpretation is the one in the three specifications and in the code.

| SECURITY_MODEL.md says | M07 interpretation |
|---|---|
| The profile is carried explicitly as an authenticated DCLP v1 block (section 5 step 4, section 6 caps: 66,377-byte profile block, 4 KiB header, container cap) | There is no profile block. The 32-byte seed is in the header (authenticated as AAD) and the V4 profile is regenerated from it after the tag verified. Header is 90 bytes, overhead 106 bytes (`EnvelopeLimits`), payload at most 64 MiB + 16. |
| Two modes named Experimental (no authentication) and Protected, default policy Protected | Mode byte 1 = AEAD only (payload = plaintext), mode 2 = DCL-128 CBC inside AEAD. Both are authenticated by the AEAD; there is no unauthenticated mode in the envelope. `DclEnvelope` has no "Experimental" output. The DCL layer is still treated as adding zero security. |
| KDF labels `DCL-128/v1/...` with generator version 1 | The labels are still `DCL-128/v1/aead`, `/transform`, `/roundkeys`, `/iv` (key schedule version 1), but the generator version in the header is 4 for mode 2 and 0 for mode 1. "v1" in a label is the key-schedule version, not the generator version. |
| Caps: container = plaintext + 4 KiB + 66,377 + 16 + 16 | Plaintext 64 MiB; payload 64 MiB (mode 1) or 64 MiB + 16 (mode 2); total file = 106 + payload. Checked against the actual file length before any allocation sized by the header. |
| Public outcomes: format rejected / decryption failed (section 8) | Four outcomes: `EnvelopeFormatException` (public structure or policy, before key use), `DecryptionFailedException` (anything after key use, one constant message), `OperationCanceledException` (only for the caller's own token, see E6), `PlatformNotSupportedException` (algorithm unavailable, never a fallback). The CLI maps them to exit 3, 4 and 5 (the library cancellation exists in-process only; Ctrl+C in the CLI ends the process with 130). |
| Policy "accepted format and generator versions" | Generator version 4 only (E4); mode and AEAD allow-lists default to both. |

A short "M07 superseding note" at the top of `SECURITY_MODEL.md` points to this file.
