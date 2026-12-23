# DCL-128 Security Model

> **M08 superseding note.** This document is the M01 design baseline. The implemented format is the `.dcl` container version 1 (DCL_CONTAINER_SPECIFICATION.md): fixed 96-byte header fully authenticated, mode 1 = standard AEAD only (default, recommended), mode 2 = experimental DCL-128 inside the AEAD, no unauthenticated mode, no explicit profile block, no passwords. Where the header, sizes or modes below differ (instance id, "Experimental" mode without a tag, profile block, 4 KiB header), the container specification applies. Threat assumptions, non-goals and the claims of section 1 are unchanged: the standard AEAD provides all guarantees and DCL-128 adds none. The key-handling rules implemented by the CLI are in PORTABILITY_REPORT.md section 3.
>
> **M07 superseding note.** This document is the M01 design baseline. For the M07 envelope (90-byte header with the seed in the AAD, modes 1 = AEAD only and 2 = DCL-128 CBC inside AEAD, generator version 4, no explicit DCLP profile block, payload cap 64 MiB + 16, outcomes including cancellation and platform-not-supported) the specifications `AEAD_SPECIFICATION.md`, `ENCRYPTION_ENGINE_SPECIFICATION.md` and `KEY_SCHEDULE_SPECIFICATION.md` apply, and every divergence from this text is listed in `M07_SPEC_ERRATA.md` (section "SECURITY_MODEL.md versus M07"). The security claims in section 1 are unchanged: the standard AEAD provides all guarantees and DCL-128 adds none.

Status: design baseline for Milestone M01 (Foundation and Architecture), format version 1, generator version 1.
Scope: the `DCL.Cryptography` library only. The web application, persistence, deployment and benchmarks are outside this document, except where they hand data or keys to the library.

> DCL-128 is an academic research construction. It has not been cryptanalyzed or audited. No security property is claimed for the DCL-128 transformations themselves.

## 1. Security claims at a glance

| Mode | Confidentiality | Integrity / authenticity | What it is for |
| :--- | :--- | :--- | :--- |
| **Experimental** | **None claimed** | **None** | Studying DCL-128 behavior (round-trip, avalanche, entropy, distribution) on non-sensitive data |
| **Protected** | Provided by the standard AEAD only (AES-256-GCM or ChaCha20-Poly1305) | Provided by the standard AEAD only, covering header, profile parameters and ciphertext | Demonstrating that experimental output can be stored with standard guarantees |

Rules that follow from this table:

- Experimental mode output must never be described, labelled or returned as "encrypted" in the sense of confidentiality. API names, container mode byte and any UI text must state that it is experimental and unprotected.
- In Protected mode, every guarantee rests on the AEAD primitive, on unique nonces and on key secrecy. The DCL-128 layer is treated as adding **zero** security; Protected mode must remain sound even if DCL-128 were the identity function.
- Neither mode is production-ready.

## 2. Threat assumptions

The attacker:

- knows the full design, source code, generator algorithm and every version of it (Kerckhoffs's principle);
- can read, modify, truncate, reorder, replay and forge `.dcl` containers;
- can choose plaintexts for encryption and submit arbitrary containers for decryption (chosen-plaintext and chosen-ciphertext);
- observes public error outcomes, container sizes and coarse timing.

Trusted:

- the host OS, the .NET runtime and its `System.Security.Cryptography` implementations (AES-GCM, ChaCha20-Poly1305, HKDF, SHA-256, `RandomNumberGenerator`);
- the caller that owns the master key (key storage and user authentication belong to the application layer);
- process memory (no attacker with memory read, debugger or crash-dump access).

### Non-goals

| Non-goal | Consequence |
| :--- | :--- |
| Any security of DCL-128 on its own | Experimental mode may be fully breakable; that is acceptable for its purpose |
| Side-channel resistance of DCL-128 (table-lookup S-boxes, data-dependent timing) | Not constant-time; in Protected mode the DCL-128 layer still processes plaintext and could leak through cache timing on a shared host (accepted research risk) |
| Hiding metadata | Format version, mode, AEAD algorithm, seed, profile parameters and ciphertext length are visible |
| Key commitment | AES-GCM and ChaCha20-Poly1305 are not key-committing; single-key use per container makes this low impact |
| Key storage, password handling, multi-recipient, key rotation of stored files | Owned by the application layer; out of M01 |
| Forward secrecy, post-quantum security, anonymity | Not addressed |
| Guaranteed complete erasure of managed memory | Zeroization is best-effort (the GC may have copied buffers) |

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph TB1["TB1 · Untrusted input"]
        PT["Plaintext bytes"]
        CT["Container bytes .dcl"]
    end
    subgraph TB2["TB2 · Key owner: application layer"]
        MK["Master key, 32 bytes"]
    end
    subgraph LIB["DCL.Cryptography"]
        subgraph TB3["TB3 · Pre-authentication zone: public data only, bounded"]
            PARSE["Bounded header parser"]
            POL["Decryption policy check<br/>mode, versions, flags, AEAD id"]
        end
        subgraph TB4["TB4 · Key zone"]
            KDF["HKDF-SHA256 subkeys"]
            AEAD["AEAD verify then decrypt<br/>AES-256-GCM / ChaCha20-Poly1305"]
        end
        subgraph TB5["TB5 · Post-authentication zone"]
            GEN["Deterministic profile generator<br/>public seed"]
            VAL["Profile validator"]
            INV["DCL-128 inverse pipeline"]
        end
        RNG["RandomNumberGenerator<br/>seed, salt, nonce on encrypt"]
    end
    OUT["Recovered plaintext to caller"]
    LOG["Logs and exceptions<br/>non-secret data only"]

    CT --> PARSE --> POL
    POL -- "Protected" --> AEAD
    MK --> KDF
    KDF --> AEAD
    AEAD -- "tag valid only" --> GEN
    POL -. "Experimental: no auth, no claim" .-> GEN
    GEN --> VAL --> INV --> OUT
    KDF --> INV
    PT -. "encrypt path" .-> INV
    RNG -.-> GEN
    LIB -.-> LOG
```

| Boundary | Crossing | Main threat | Control |
| :--- | :--- | :--- | :--- |
| TB1 → TB3 | Container bytes enter the parser | Malformed or oversized input causes crash, huge allocation or long run (DoS); parser confusion | Fixed-size fields, hard limits (§6), checked arithmetic, reject unknown versions/flags before any allocation sized by input |
| TB3 → TB4 | Header selects mode and AEAD | Downgrade: attacker rewrites Protected to Experimental or swaps algorithm | Caller-supplied decryption policy; mode and algorithm in AAD and in HKDF `info` (§7) |
| TB4 → TB5 | Authenticated data reaches DCL-128 | Inverse pipeline runs on forged profile or ciphertext | Tag verified first; generator, validator and inverse run only after success (§5) |
| TB2 → TB4 | Master key enters library | Key leaks through container, logs, exceptions, `ToString`, memory reuse | §4 key handling rules |
| LIB → logs/exceptions | Diagnostics leave the library | Secret or plaintext disclosure; error oracle | Uniform errors, no secret material in messages (§8) |

## 4. Key handling

| Item | Requirement |
| :--- | :--- |
| Master key | Exactly 32 bytes, supplied by the caller as `ReadOnlySpan<byte>` or byte buffer. Any other length is rejected. Never a `string`. |
| Password input | Not supported in format v1. If added later: PBKDF2-HMAC-SHA256 via `Rfc2898DeriveBytes.Pbkdf2`, iteration count authenticated and bounded (minimum 600,000 per OWASP Password Storage Cheat Sheet, maximum fixed to cap CPU cost), new format version. |
| Per-file salt | 32 bytes from `RandomNumberGenerator`, stored in the header. |
| Subkey derivation | `HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, output, salt, info)` (RFC 5869). Distinct `info` labels give independent keys: `"DCL-128/v1/aead" ‖ mode ‖ aeadId` (32 bytes) and `"DCL-128/v1/transform"` (length defined by the cipher specification). The same master key used in both modes therefore never yields the same subkey, and a compromise of the DCL-128 subkey reveals nothing about the AEAD subkey. |
| No custom crypto for keys | No home-made KDF, MAC, RNG or key schedule for anything outside the DCL-128 research layer. |
| Nonce | 12 bytes from `RandomNumberGenerator` per container. Because every container uses a fresh HKDF salt, each AEAD key encrypts exactly one message, so a nonce collision would also require a 256-bit salt collision. One AEAD invocation per container; a nonce is never derived from the seed or a counter shared across files. |
| Tag | 16 bytes; `new AesGcm(key, tagSizeInBytes: 16)`; truncated tags rejected. |
| Zeroization | Master-key copies, salt-bound subkeys, round keys, key-dependent tables and intermediate plaintext buffers are cleared with `CryptographicOperations.ZeroMemory` in `finally` blocks. Pooled buffers are returned with `clearArray: true`. `AesGcm`/`ChaCha20Poly1305` instances are disposed. |
| Subkey objects (M02) | `XorRoundKeyTransformation` holds one private 16-byte copy, zeroed by `Dispose` (best effort in managed memory); the pipeline that creates it disposes it. Exceptions, `ToString` and the debugger view never show it. Test code uses synthetic keys only. |
| No key exposure | Keys and subkeys never appear in the container, logs, exception messages, `ToString`, debugger display or serialized output. Key-holding types are not `record` types (records print all members) or must override `PrintMembers`; they are excluded from every serializer. |

## 5. Metadata authentication (Protected mode)

- **AAD = the exact header bytes as read from the input**, from the magic value up to the first ciphertext byte: magic, format version, mode, flags, AEAD algorithm id, instance id, generator version, seed, HKDF salt, nonce, profile parameters (including round count) and ciphertext length. Nothing that influences decoding may sit outside the AAD.
- AAD is the raw byte span read from the input, not a re-serialization. The parser rejects non-canonical encodings so that one logical header has exactly one byte representation.
- Order of operations on decrypt:
  1. Bounded parse of public header fields (TB3). No profile generation, no key use.
  2. Policy check (§7).
  3. Derive AEAD subkey; verify tag and decrypt with the BCL AEAD.
  4. Only on success: decode the authenticated DCLP profile block, validate it, run the DCL-128 inverse, remove padding. The profile is carried explicitly in the container (see DECISIONS ADR-003); a generator version and seed may be recorded for provenance but are not required to rebuild the profile.
- On tag failure the decrypted buffer is zeroed and discarded; no step of 4 runs.
- Any manual comparison of secret-dependent values uses `CryptographicOperations.FixedTimeEquals`.

## 6. Input validation and resource limits

All limits are named constants in one place and enforced before allocation. Configuration may lower a limit, never raise it above the hard cap.

| Limit | Value (format v1) |
| :--- | :--- |
| Block / state size | 16 bytes |
| Plaintext size, hard cap | 64 MiB (67,108,864 bytes) |
| Container size, hard cap | plaintext cap + 4 KiB fixed header + 66,377 bytes profile block + 16 bytes padding + 16 bytes tag |
| Fixed header fields (excluding the profile block) | ≤ 4 KiB |
| Serialized profile (DCLP v1) | ≤ 66,377 bytes structurally decodable (`CanonicalProfileFormat.MaxEncodedBytes`); ≤ 66,121 bytes semantically valid under catalogue v1 |
| Rounds | 1 to 32 |
| Transformations per round | 1 to 8 |
| Total transformations per profile | ≤ 256 |
| Seed | 0 bytes for manual profiles (generator version 0), otherwise exactly 32 bytes |
| HKDF salt | exactly 32 bytes |
| Nonce | exactly 12 bytes |
| Tag | exactly 16 bytes |
| Instance id | exactly 16 bytes |
| Free-text header fields | none in v1 |

Parsing rules:

- Every length field is checked against its cap and against the remaining input before use; the decoder keeps all offsets and lengths below 66,377 and 65,535 respectively, so integer overflow cannot occur; later container parsers must use `checked` arithmetic.
- Unknown format version, generator version (rejected by the validator after decoding, as `InvalidProfileException`, unless listed in `ProfileLimits.SupportedGeneratorVersions`), mode, AEAD id or transformation type is rejected. Reserved flag bits must be zero.
- Transformation types come from a closed enum allow-list; no reflection, no type names in data, no polymorphic deserialization by type name, no code generation or execution.
- Truncated input, trailing bytes after the tag and ciphertext lengths not matching the block structure are rejected.
- No recursion driven by input; working memory per operation is bounded by about twice the input size plus a fixed overhead.
- The validator proves invertibility of each stage before execution (S-box is a bijection on 0..255, permutation is a bijection on its index set, rotation amounts in range, MixColumns matrix is invertible over GF(2^8)) on both encrypt (self-check of generator output) and decrypt.

## 7. Versioning and downgrade rules

- The encryptor always writes the current format and generator version; it never writes an older one.
- The decryptor takes an explicit **decryption policy** from the caller: required mode (default **Protected**), allowed AEAD algorithms, accepted format and generator versions. A container that does not match is rejected.
- No automatic fallback: never retry as Experimental after a Protected failure, never switch AEAD algorithm, never "try" another version.
- Mode and AEAD id are both in the AAD and in the HKDF `info`, so rewriting them breaks authentication.
- Round count and profile parameters are authenticated in Protected mode. In Experimental mode they can be altered by anyone; that only yields wrong output and is within the "no claim" scope.
- ChaCha20-Poly1305 is used only when `ChaCha20Poly1305.IsSupported`; otherwise the operation fails rather than silently switching.
- Retiring a version means removing it from the accepted set in a new release; the change is recorded in the format specification.

## 8. Failure behavior

- **Fail closed.** No partial plaintext is returned or written. Output buffers are zeroed on any failure.
- Public outcomes are limited to two:
  - **Format rejected**: checks on public structure in TB3, before any key is used.
  - **Decryption failed**: anything after key use (tag mismatch, post-auth validation, padding, inverse failure). One exception type, one fixed message.
- No finer distinction after key use, so no padding or validation oracle exists in Protected mode.
- Exception messages and logs may contain the instance id, versions, mode, sizes and an internal reason code; never keys, subkeys, plaintext or derived tables.
- Experimental mode follows the same error shapes but offers no oracle-resistance guarantee.

## 9. Randomness

- Every security-relevant random value (seed, salt, nonce, instance id, test keys) comes from `System.Security.Cryptography.RandomNumberGenerator` (`Fill`, `GetBytes`, `GetInt32`).
- `System.Random` is prohibited in the library (analyzer CA5394 enabled as an error).
- (Implemented in M03 as generator version 1; see GENERATOR_V1_SPECIFICATION.md. The seed is public and is never a key.) Profile generation must be reproducible across platforms and .NET versions, so it uses a specified byte stream rather than any runtime PRNG: HKDF-Expand-SHA256 with the seed as PRK input and `info = "DCL-128/v1/profile" ‖ counter`. Integer sampling uses rejection sampling (no modulo bias); permutations use Fisher–Yates over that stream.

## 10. Profile determinism and seed secrecy

- `profile = Generate(generatorVersion, seed, parameters)` is deterministic and public. The seed is stored in clear in the header.
- **The profile is assumed known to the attacker.** No security argument may rely on the seed, the generated structure or the generator algorithm being secret; the design is published.
- Key material enters DCL-128 only through the HKDF transform subkey. "A different cipher per file" is a research property about structural variation, not a security mechanism.
- Distinct seeds do not guarantee distinct profiles; collisions are possible and are a research observation, not a failure.

## 11. Preliminary observations: what they do and do not imply

Externally supplied, unkeyed Python observations on 16-byte blocks (128,000 single-bit comparisons per configuration, 516,000 inverses checked). Not reproduced by DCL.

| Configuration | Avg. changed bits of 128 |
| :--- | :--- |
| Independent random pairing | 44.30 |
| Controlled dynamic grouping | 64.18 |
| Fixed controlled grouping | 64.22 |
| Linear controlled grouping, no nonlinear substitution | 22.00 |

They suggest:

- the tested constructions were invertible on the inputs checked;
- the grouping strategies reached an average close to 64, the expected value for an ideal random permutation, while the linear variant did not.

They do **not** show:

- security of any kind; they were unkeyed and measure a single-bit diffusion average only;
- resistance to differential, linear, algebraic, related-key or slide attacks, or the absence of distinguishers. A mean of about 64 says nothing about the distribution per output bit or about bias;
- that the C# implementation behaves the same; results must be re-measured with keyed profiles in the Analysis Lab before being cited;
- any advantage over AES or ChaCha20.

## 12. Residual risks

| Risk | Rating | Status |
| :--- | :--- | :--- |
| DCL-128 is insecure in isolation | High for Experimental mode | Accepted by design; mitigated by "no claim" labelling and default Protected policy |
| Cache-timing leakage of plaintext through DCL-128 table lookups in Protected mode | Low (requires co-resident attacker; non-goal) | Accepted for the research prototype |
| Managed-memory copies of keys survive zeroization | Low | Accepted; best-effort zeroization |
| Metadata (size, mode, versions) visible | Low | Accepted; documented |
| Non-key-committing AEAD | Low | Accepted; one key per container |
| Decrypted plaintext readable by others during or after `decrypt` (D-11) | Low | Fixed in M09: owner-only from creation, checked before writing; `--allow-unprotected` accepts the risk explicitly. A hard kill or power loss can leave the owner-only `.dcl-*.tmp` file |
| Timing of DCL-128 depends on data: the GF(2^8) multiply in `MixColumns` branched on state bytes (M09 profiling) | Low inside the AEAD; the experimental layer is only used after authentication on decryption, but on encryption it processes plaintext | M10: `MixColumns` is now masked XORs of precomputed words, with no branch or memory index that depends on the state in the source and in the x64 JIT output inspected (M10_OPTIMIZATION_RESULTS.md section 4). Not measured as constant-time. `SubstituteBytes` still indexes a 256-byte table by state bytes (row above) |

## 13. Development controls

- Security analyzers enabled with CA5394 (insecure randomness), CA5350/CA5351 (weak algorithms) as errors.
- NuGet audit enabled; no third-party cryptographic packages.
- Secret scanning before merge; test vectors use obviously synthetic keys.
- Every change to the container format, limits or KDF labels updates this document and the format specification together.

## References

- NIST SP 800-38D, *Galois/Counter Mode (GCM) and GMAC*, Nov 2007.
- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols*, Jun 2018.
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, May 2010.
- OWASP ASVS 5.0.0 (May 2025), chapter V11 Cryptography.
- OWASP Password Storage Cheat Sheet (PBKDF2-HMAC-SHA256 guidance), accessed 2026-12.
- Microsoft Learn, *.NET cryptography model*, `HKDF`, `AesGcm`, `ChaCha20Poly1305`, `CryptographicOperations`, `RandomNumberGenerator` API reference for .NET 10.
