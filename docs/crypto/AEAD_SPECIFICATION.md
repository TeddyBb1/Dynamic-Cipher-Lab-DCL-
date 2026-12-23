# Authenticated encryption and the M07 envelope (frozen for M07)

> **Superseded in M08.** The `DCLX` envelope of section 2 no longer exists in the code. DCL_CONTAINER_SPECIFICATION.md defines the `.dcl` format; the algorithms, the order of operations and the failure behaviour described here were kept. In M08 the code names `Envelope*` became `Container*`.

Status: **frozen for M07 at the first commit that contains it.** The envelope defined here is a **provisional M07 test envelope**, magic `DCLX`: it exists so the encryption flow can be exercised end to end. It is **not** the final `.dcl` container, whose format is defined in M08 and may differ in every field. Nothing outside tests, the CLI demonstrator and the M08 proposal may depend on these bytes staying stable beyond M07.

Guarantees come only from the standard AEAD primitives of .NET (`System.Security.Cryptography.AesGcm`, `ChaCha20Poly1305`). The experimental DCL-128 layer adds **zero** security (SECURITY_MODEL.md section 1) and the envelope stays sound if it is replaced by the identity (mode 1 below, and the identity-layer tests).

Related: KEY_SCHEDULE_SPECIFICATION.md (keys, labels), ENCRYPTION_ENGINE_SPECIFICATION.md (inner layer), SECURITY_MODEL.md (threat model, failure behaviour).

## 1. Algorithms

| Id | Algorithm | Key | Nonce | Tag | Availability check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | AES-256-GCM (`AesGcm`, NIST SP 800-38D) | 32 bytes | 12 bytes | 16 bytes (`tagSizeInBytes: 16`) | `AesGcm.IsSupported` |
| 2 | ChaCha20-Poly1305 (`ChaCha20Poly1305`, RFC 8439) | 32 bytes | 12 bytes | 16 bytes | `ChaCha20Poly1305.IsSupported` |

- Only these two ids exist. There is no negotiation, no fallback and no "try the other one": if the requested algorithm is not supported on the platform, encrypt and decrypt fail with `PlatformNotSupportedException` and produce nothing. (Real support is recorded in M07_PERFORMANCE_RESULTS.md and M07_SECURITY_REVIEW.md for the platform used; ChaCha20-Poly1305 depends on the OS crypto library.)
- Default algorithm for encryption: AES-256-GCM.
- One AEAD call per container, one fresh key per container (KEY_SCHEDULE_SPECIFICATION.md section 1, rule 4). The nonce is 12 random bytes from `RandomNumberGenerator`; because each `K_A` is used once, a nonce collision would also need a 256-bit salt collision.
- The AEAD instance is created with the 16-byte tag size explicitly, disposed in `finally`, and its key buffer is zeroed.

## 2. Envelope layout (version byte 0, all integers big-endian)

| Offset | Size | Field | Value / rule |
| :--- | :--- | :--- | :--- |
| 0 | 4 | magic | `44 43 4C 58` ("DCLX"); anything else: format rejected |
| 4 | 1 | envelope version | `00` (M07 provisional); other: rejected |
| 5 | 1 | mode | 1 = AEAD only (inner layer is identity), 2 = DCL-128 inside AEAD; other: rejected |
| 6 | 1 | aeadId | 1 or 2 (section 1); other: rejected |
| 7 | 1 | flags | must be `00`; any bit set: rejected |
| 8 | 2 | generatorVersion | mode 2: `0004` (V4 only); mode 1: `0000`; other: rejected |
| 10 | 32 | salt | random |
| 42 | 12 | nonce | random |
| 54 | 32 | seed | mode 2: random public generator seed; mode 1: all zero (non-zero: rejected) |
| 86 | 4 | payloadLength `P` | length of the ciphertext in bytes: mode 1: plaintext length (0 to 64 MiB); mode 2: a multiple of 16 from 16 to 64 MiB + 16; otherwise rejected |
| 90 | `P` | ciphertext | AEAD ciphertext (same length as the inner payload) |
| 90 + `P` | 16 | tag | AEAD tag |

Total length is exactly `106 + P` bytes. Shorter input (truncated) or longer input (trailing bytes) is rejected. Header length is the constant 90 bytes. There are no free-text, variable-length or optional header fields, so one logical container has exactly one byte representation (the parser accepts no other encoding).

Plaintext hard cap: 64 MiB = 67,108,864 bytes (SECURITY_MODEL.md section 6); `P` is checked against the cap and against the actual input length **before** any allocation sized by it.

## 3. Associated data

`AAD = the 90 header bytes exactly as read from the input` (magic through payloadLength). The decryptor passes the original byte span, never a re-serialization. Mode, aeadId, generatorVersion, seed, salt, nonce and payloadLength are therefore all authenticated; rewriting mode or aeadId also changes `K_A` (they are in the HKDF label), so a downgrade fails twice.

## 4. Encrypt (order is normative)

1. Validate arguments: master key exactly 32 bytes, plaintext at most 64 MiB, options valid, algorithm supported. Nothing secret is allocated before this.
2. Draw salt (32), nonce (12) and, for mode 2, the profile via `CipherProfileGeneratorV4.GenerateFresh()` (the seed is the profile's seed).
3. Inner layer: mode 1 payload = plaintext; mode 2 payload = DCL-128 CBC with PKCS#7 padding (ENCRYPTION_ENGINE_SPECIFICATION.md), using `K_T`, round keys and `IV` of the key schedule.
4. Derive `K_A`; build the header; AEAD-encrypt the payload with AAD = header; zero `K_A`, `K_T`, round keys, intermediate buffers.
5. Output = header || ciphertext || tag. No partial output on failure.

## 5. Decrypt (order is normative; this is the security-critical part)

1. **Bounded public parse** of the 90 header bytes and the total length (section 2). No allocation sized by an unchecked field, no key use, no profile generation. Failure: `EnvelopeFormatException` ("format rejected").
2. **Policy check** (`DecryptionPolicy`: allowed modes, allowed AEAD ids, allowed generator versions, maximum payload; defaults: both modes, both AEADs, generator version 4, 64 MiB). Mismatch: `EnvelopeFormatException`. No automatic fallback of any kind.
3. Derive `K_A` (only `K_A`; **`K_T`, the round keys and the IV do not exist yet**).
4. **AEAD verify and decrypt** into a buffer of `P` bytes with AAD = the header bytes. On failure: the output buffer is zeroed and discarded, `K_A` is zeroed, and `DecryptionFailedException` is thrown. **Steps 5 to 7 do not run: no profile generation, no profile validation, no derivation of `K_T`, round keys or IV, no inner inverse, no padding check.** No other algorithm or mode is tried.
5. Only after the tag verified, mode 2: derive `K_T`, regenerate and validate the V4 profile from the authenticated seed (it must equal `CipherProfileGeneratorV4.Generate(seed)` and pass `ProfileValidator`), derive `n` round keys and `IV`, build the pipeline, run the CBC inverse, check and remove padding.
6. Any failure in step 5 (generation, validation, key count mismatch, padding) throws the same `DecryptionFailedException`: one type, one fixed message, so there is no padding or validation oracle.
7. Zero every secret buffer in `finally`. Return the plaintext only if every step succeeded; the caller owns and zeroes it.

`VerifyAuthentication(masterKey, envelope, policy)` runs steps 1 to 4 only (scratch output zeroed) and returns a boolean for tag validity; format and policy failures throw `EnvelopeFormatException`; it never runs steps 5 to 7.

## 6. Failure behaviour and diagnostics

- Two public outcomes only: `EnvelopeFormatException` (public structure, before any key use) and `DecryptionFailedException` (after key use). The latter has a constant message and carries no reason. `EnvelopeFormatException` may name the rejected public field (for example `PayloadLength`), never a value derived from a secret.
- Exceptions, `ToString` and logs contain no key, subkey, plaintext or derived table.
- No output is produced on failure; in the CLI an output file does not exist after a failed decryption (written to a temporary file in the same directory only after full success, then moved without overwrite).
- Source files are opened read-only and never modified, overwritten or deleted by the library or the CLI.

## 7. Non-goals and residual risks

Metadata (mode, algorithm, seed, salt, nonce, length) is visible. AES-GCM and ChaCha20-Poly1305 are not key-committing (one key per container limits the impact). Format downgrade is prevented by the caller policy plus the authenticated header, not by secrecy. Cache-timing of the DCL table lookups is out of scope (SECURITY_MODEL.md section 2). No claim about the envelope beyond the standard AEAD guarantees under unique `(key, nonce)` and secret `MK`.

## 8. Required tests (acceptance)

AES-GCM and ChaCha20-Poly1305 known-answer tests (NIST/RFC 8439 vectors) through the library wrappers; every header byte flipped (and every bit of salt, nonce, seed, mode, aeadId, length) is rejected; truncation at every length from 0 to the end and trailing bytes are rejected; wrong key; tag flipped; a spy inner layer proving that no inner inverse, no `K_T` derivation and no profile generation occur when authentication fails; identity inner layer gives identical protection outcomes; no output file after failure; zeroization of buffers on success and failure.
