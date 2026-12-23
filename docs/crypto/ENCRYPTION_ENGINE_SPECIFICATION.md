# DCL-128 experimental encryption engine specification (M07, frozen)

Status: **EXPERIMENTAL, frozen for M07 at the first commit that contains it.** The engine applies a generated Generator V4 profile and its round keys to data of any length. It is the *inner* layer of the envelope of AEAD_SPECIFICATION.md. **No security property is claimed for it.** It has not been cryptanalysed; its multi-round bounds (MULTI_ROUND_ANALYSIS.md) are relaxed-model lower bounds on active S-boxes, not a security level. It must never protect data by itself; confidentiality and integrity come only from the outer standard AEAD. Mode CBC and PKCS#7 padding are standard constructions chosen for simplicity, not proposed as novel.

Related: KEY_SCHEDULE_SPECIFICATION.md, AEAD_SPECIFICATION.md, GENERATOR_V4_SPECIFICATION.md, DCL128_SPECIFICATION.md.

## 1. Block function

`E_K` = `ExperimentalTransformationPipeline.Forward` of the V4 profile built with round keys `K[0..7]` (a bijection on 16-byte blocks); `D_K` = its `Inverse`. Block size 16 bytes. The pipeline is built once per operation, is not shared between operations and is disposed (zeroing its key copies) in `finally`.

## 2. Mode of operation: CBC with a derived secret IV

```
C_0 = IV                                (16 bytes, KEY_SCHEDULE_SPECIFICATION.md section 3)
C_i = E_K( P_i XOR C_{i-1} )            i = 1 .. m
P_i = D_K( C_i ) XOR C_{i-1}
```

Reasons: the block function is a permutation and a mode is needed; ECB would reveal equal blocks (inside the AEAD this is not a confidentiality issue, but an unmodified ECB would make the engine useless for study); CBC uses both `Forward` and `Inverse` of the pipeline, so both directions are exercised. A fresh `K_T` (hence `IV`) per container makes the IV unique per key. The IV is derived, not transmitted. The mode is sequential on encrypt (the chain) and parallelizable on decrypt; M07 implements it sequentially.

## 3. Padding (PKCS#7, always applied)

For a plaintext of `L` bytes, `pad = 16 - (L mod 16)` (1 to 16), append `pad` bytes each equal to `pad`. The padded length is a multiple of 16 and strictly greater than `L`; payload length `P = L + pad`. Examples: `L = 0` -> 16 bytes `10`x16 (one block); `L = 1` -> 15 pad bytes `0F`; `L = 15` -> 1 byte `01`; `L = 16` -> a full block of `10`; `L = 17` -> 15 pad bytes.

Validation on decrypt (after authentication only): the payload length is a multiple of 16 and at least 16 (already guaranteed by the envelope), the last byte `pad` is in 1..16, and the last `pad` bytes all equal `pad`. Any violation is a `DecryptionFailedException` (the same single failure as any other post-authentication failure); the check is written without data-dependent early exit on the pad bytes. After a tag has verified, a padding failure can only mean a bug or a ciphertext produced by a faulty encryptor, never an attacker, so no padding oracle exists.

## 4. Limits

| Item | Rule |
| :--- | :--- |
| Plaintext length | 0 to 64 MiB (67,108,864 bytes), inclusive; larger input is rejected before allocation (`ArgumentOutOfRangeException` on encrypt, envelope rejection on decrypt) |
| Payload length | plaintext padded up to the next multiple of 16 that is strictly larger; at most 64 MiB + 16 |
| Empty input | allowed; one all-padding block |
| Memory | whole-message in memory, bounded: peak about 3 x payload (input, working buffer, output) plus about 2 KiB of constants; for 64 MiB about 200 MiB. Parallel decryption (section 5) adds one 64 KiB + 16 byte private buffer per worker (at most 8). The limit is documented, not configurable above the hard cap |
| Round keys | `n` = the profile's `XorRoundKey` count (8 for V4); the key buffer is exactly `16 n` bytes, otherwise `ArgumentException` |
| Profile | V4 only for M07; any other generator version is rejected by the envelope; the profile must pass `ProfileValidator` |

## 5. Interruption and errors

- The engine is all-or-nothing: it writes into a caller-owned buffer and returns normally only when every block was processed. After any exception the destination buffer is zeroed and must be discarded; no partial result is exposed.
- Cooperative cancellation: a `CancellationToken` is checked every 4,096 blocks (64 KiB). Cancellation throws `OperationCanceledException`, zeroes the buffers and leaves no output.
- Decryption (M10, implementation only): CBC decryption has no dependency between blocks, so payloads of 16,384 blocks (256 KiB) or more are decrypted in chunks of 4,096 blocks by up to `min(8, logical processors / 2)` workers. The calling thread copies each chunk and the ciphertext block before it into a private buffer, checks cancellation at the same block indices as the sequential loop, and copies the results back in order; the private buffers are zeroed afterwards. The output is identical for every worker count. Encryption is sequential (each block depends on the previous ciphertext block).
- The envelope layer and the CLI never leave a partial output file: output goes to a temporary file in the destination directory, is moved into place without overwriting after full success, and the temporary file is deleted (zero-filled first) on any failure.
- Failure of the engine during decrypt is reported as `DecryptionFailedException` by the envelope; during encrypt as an `InvalidOperationException` with a constant message.

## 6. Position in the flow (normative; AEAD_SPECIFICATION.md sections 4 and 5)

Encrypt: pad -> CBC (`E_K`) -> AEAD. Decrypt: AEAD verify and decrypt -> **only then** derive `K_T`, round keys, `IV`; regenerate and validate the profile; build the pipeline; CBC inverse; remove padding. The engine is reached through an internal interface so that tests can substitute the **identity inner layer** (payload equals plaintext, no padding) and a **spy** that records whether any inner operation, key derivation or profile generation happened; both are used to prove that (a) an authentication failure runs none of them and (b) the protection outcomes (tamper, truncation, wrong key) are the same with the identity layer.

## 7. Testing

Round trip for lengths 0, 1, 15, 16, 17, 31, 32, 33 and random lengths up to 1 MiB with random keys and profiles; 1 MiB and 10 MiB files; ciphertext differs from plaintext; the same plaintext under two containers gives different ciphertexts (fresh salt, seed, nonce); an independent Python oracle (`tools/research/dcl_engine_oracle.py`, written from this document and `dcl_generator_v4_oracle.py`, no shared code with C#) produces the CBC payload for fixed profile, round keys and IV and C# must match byte for byte; padding validation cases (0, 17 and 32 as last byte, mixed pad bytes) rejected; limits (64 MiB + 1 rejected, wrong key buffer length); cancellation and exception cleanup (buffers zero); mutation tests of the mode, the padding and the order of operations.

## 8. Non-claims

CBC with a 128-bit block has a birthday limit that is irrelevant at the 64 MiB cap, and the IV/key pair is unique per container. No statement is made about the security of the block function, the mode composed with it, or the padding beyond "standard constructions, used once per key". The DCL layer is not constant-time (table lookups indexed by data and keys); inside a standard AEAD this can only add risk against a local timing observer, never remove protection. The engine's cost is a computational cost, not a security benefit.
