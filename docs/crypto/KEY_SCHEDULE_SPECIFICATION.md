# DCL key management and key schedule specification (M07, frozen)

Status: **frozen for M07 at the first commit that contains it.** Any change to a label, length, encoding or order is a new key-schedule version (`v2`), never an edit. This specification resolves the open questions of KEY_SCHEDULE_RESEARCH.md (section 6) and fixes the secrets, public values and lifetimes of the DCL system. It makes **no claim of security for DCL-128**; the standard AEAD (AEAD_SPECIFICATION.md) is the only protection.

Related: SECURITY_MODEL.md (sections 4, 5, 8, 9), ENCRYPTION_ENGINE_SPECIFICATION.md, AEAD_SPECIFICATION.md, GENERATOR_V4_SPECIFICATION.md.

## 1. Values and their status

| Value | Size | Secret? | Source | Lifetime / handling |
| :--- | :--- | :--- | :--- | :--- |
| **Master key** `MK` | 32 bytes | **secret** | caller (key owner); the CLI reads a key file | owned by the caller. The library never stores it; copies are made only into pinned or stack buffers that are zeroed in `finally` |
| **Generator seed** `seed` | 32 bytes | **public** | `RandomNumberGenerator`, fresh per container | stored in clear in the header; never derived from `MK`, `K_T` or any key, never used as a key |
| **Salt** `salt` | 32 bytes | public | `RandomNumberGenerator`, fresh per container | stored in clear in the header; authenticated (AAD) |
| **Nonce** `nonce` | 12 bytes | public | `RandomNumberGenerator`, fresh per container | stored in clear; one AEAD call per container; never derived from anything |
| **AEAD key** `K_A` | 32 bytes | **secret** | HKDF from `MK`, `salt` (section 3) | exists only during one AEAD call; zeroed immediately after |
| **Transform key** `K_T` | 32 bytes | **secret** | HKDF from `MK`, `salt` | used only as the PRK of the Expand steps of section 3 (round keys, IV); zeroed right after `K[0..n-1]` and `IV` are derived |
| **Round keys** `K[0..n-1]` | `n` x 16 bytes (`n` = 8 for V4) | **secret** | HKDF-Expand from `K_T` | copied into the `XorRoundKey` stages of one pipeline; zeroed when the pipeline is disposed |
| **Inner IV** `IV` | 16 bytes | **secret** (derived, not transmitted) | HKDF-Expand from `K_T` | used once as the CBC chaining value; zeroed after use |
| **Profile** | 2,505 bytes (V4) | public | `CipherProfileGeneratorV4.Generate(seed)` | public structure; diversity of profiles is **not** a secrecy mechanism (SECURITY_MODEL section 10) |

Rules:
1. **Profile diversity is not secrecy.** A profile is a deterministic public function of the public seed. An attacker is assumed to know it. All secrecy of the system rests on `MK`.
2. `MK` is exactly 32 uniformly random bytes. Passwords are not supported in M07 (they would need PBKDF2 and a new envelope version). Any other length is rejected with `ArgumentException` before use.
3. Seed, salt and nonce are drawn independently, each with its own call to `RandomNumberGenerator.GetBytes` or `Fill`. `System.Random` is prohibited (analyzer CA5394).
4. One container uses one fresh salt, hence one fresh `K_A` and `K_T`: every key encrypts exactly one message.

## 2. Primitives

HKDF-SHA-256 as implemented by `System.Security.Cryptography.HKDF` (RFC 5869) only. No custom KDF, MAC or RNG. `HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, outputLength, salt, info)` is Extract-then-Expand; `HKDF.Expand(HashAlgorithmName.SHA256, prk, output, info)` is Expand only. `||` is concatenation, `U16(x)` is a 2-byte big-endian integer, labels are ASCII, with no terminator.

## 3. Derivation (version label `v1`)

```
K_A   = HKDF.DeriveKey(SHA256, MK, L = 32, salt, info = "DCL-128/v1/aead" || mode || aeadId)       info length 17
K_T   = HKDF.DeriveKey(SHA256, MK, L = 32, salt, info = "DCL-128/v1/transform")                    info length 20
K[k]  = HKDF.Expand   (SHA256, prk = K_T, L = 16, info = "DCL-128/v1/roundkeys" || U16(k) || U16(n))   k = 0 .. n-1, info length 24
IV    = HKDF.Expand   (SHA256, prk = K_T, L = 16, info = "DCL-128/v1/iv"        || U16(n))            info length 15
```

- `mode` is one byte (1 = AEAD only, 2 = DCL-128 inside AEAD) and `aeadId` one byte (1 = AES-256-GCM, 2 = ChaCha20-Poly1305), exactly the header bytes (AEAD_SPECIFICATION.md).
- `K_T` is **not** derived in mode 1. In mode 2 it is derived **only after** the AEAD tag has verified (ENCRYPTION_ENGINE_SPECIFICATION.md section 6); on encrypt it is derived before the transformation.
- `n` is the number of `XorRoundKey` descriptors of the profile (8 for every V4 profile). Valid range 1 to 256 (a profile may have at most 256 transformations); `n = 0` and `n > 256` are rejected.
- Index and count are explicit in `info` (variant KS-1 of KEY_SCHEDULE_RESEARCH.md: 8 + 1 HMAC Expand calls plus two Extract/Expand pairs). The bulk variant KS-1b is **not** used.
- All labels are fixed-length ASCII followed by fixed-width integers, so no `info` string is a prefix of another with a different parse.

### 3.1 Domain separation table

| Stream | Key / PRK | `info` (before the HMAC counter byte) | Output use |
| :--- | :--- | :--- | :--- |
| Profile stream (existing, GENERATOR_V4) | `seed` (public) | `"DCL-128/v4/profile" || UInt32BE(counter)` | profile bytes, not keys |
| `K_A` | `Extract(salt, MK)` | `"DCL-128/v1/aead" || mode || aeadId` | AEAD key only |
| `K_T` | `Extract(salt, MK)` | `"DCL-128/v1/transform"` | PRK for the two rows below only |
| `K[k]` | `K_T` | `"DCL-128/v1/roundkeys" || U16(k) || U16(n)` | `XorRoundKey` only |
| `IV` | `K_T` | `"DCL-128/v1/iv" || U16(n)` | CBC chaining value only |

`vN` in a profile-stream label is the **generator** version; `v1` in a key-derivation label is the **key-schedule** version. They are independent counters.

### 3.2 Resolution of the open questions of KEY_SCHEDULE_RESEARCH.md section 6

| # | Question | Decision |
| :--- | :--- | :--- |
| 1 | KS-1 or KS-1b | **KS-1** (explicit index). Cost (10 HMAC calls for `n = 8`) is negligible against the DCL transformation |
| 2 | Mode and AEAD id in the `K_T` label | **No.** `K_T` is derived only in the authenticated modes, the AEAD key already binds mode and id, and the header (including mode and id) is authenticated. If an unauthenticated mode is ever added it needs a different label (a new key-schedule version) |
| 3 | Trailing `XorRoundKey` (n = 9) | **Not in M07.** It is a profile question (V5), out of scope. The consequence stays documented: the last S-box layer and linear layer have no key addition after them (KEY_SCHEDULE_RESEARCH.md 2.3) |
| 4 | Inner IV or tweak | **Yes**: `IV` derived from `K_T` (row above); CBC needs a secret or unpredictable IV and each `K_T` is used for one message only |
| 5 | Bind `n` in `info` | **Yes**, for round keys and IV |
| 6 | Password input | Not in M07 |
| 7 | KMAC / cSHAKE | Not used (platform dependent) |
| 8 | Seed independence | **Rule**: seed from `RandomNumberGenerator` only, never from key material; enforced by API (the seed type is `ReadOnlySpan<byte>` produced inside the engine; the key schedule never receives it) |
| 9 | ADR numbering | ADR-036 (key schedule), ADR-037 (layered envelope), ADR-038 (CBC mode and padding) |

## 4. API contract (internal library surface)

```
static class DclKeySchedule
    const int MasterKeyLength = 32, SaltLength = 32, RoundKeyLength = 16, MaxRoundKeys = 256
    static void DeriveAeadKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, byte mode, byte aeadId, Span<byte> key32)
    static void DeriveTransformKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, Span<byte> key32)
    static void DeriveRoundKeys(ReadOnlySpan<byte> transformKey, int n, Span<byte> roundKeys /* 16*n */)
    static void DeriveIv(ReadOnlySpan<byte> transformKey, int n, Span<byte> iv16)
```

Errors: wrong lengths throw `ArgumentException` (programming error, no secret in the message; only lengths are named). No method returns, logs or stores key bytes; no method allocates a key on the managed heap other than the caller-provided spans; no `string`. Types that hold keys are not `record`s, override `ToString` to a constant and are `IDisposable` with `CryptographicOperations.ZeroMemory`.

## 5. Zeroization and memory

Best effort in managed memory (the GC may copy arrays; this is stated, not hidden):
- every secret buffer (`MK` copy, `K_A`, `K_T`, `K[*]`, `IV`, plaintext and intermediate blocks) is `stackalloc`-ed or pooled, and cleared with `CryptographicOperations.ZeroMemory` in `finally`, also on exceptions;
- pooled arrays are returned with `clearArray: true`;
- `K_A` is cleared immediately after the AEAD call; `K_T` immediately after `K[*]` and `IV` are derived; round keys when the pipeline is disposed;
- keys never appear in exception messages, `ToString`, debugger views, logs, diagnostics or the CLI output.

## 6. Test vectors and verification

1. RFC 5869 Test Cases 1 to 3 (SHA-256) run against the BCL `HKDF` in the C# tests.
2. Frozen known-answer vectors for `K_A`, `K_T`, `K[0..7]`, `IV` for synthetic inputs (including the vectors of KEY_SCHEDULE_RESEARCH.md section 5.2) are produced by the independent Python oracle `tools/research/dcl_keyschedule_oracle.py`, written from this document and sharing no code with the C# implementation, and asserted in `KeyScheduleTests`.
3. A cross-check script compares C# and Python for at least 1,000 random `(MK, salt, mode, aeadId, n)` tuples with 0 discrepancies, with negative tests.
4. Mutation tests of the schedule (swapped endianness, omitted `n` or `k`, changed label byte, last instead of first 16 bytes, master key used as PRK, reused AEAD label, wrong mode byte) must all be detected.

## 7. Non-claims

No security of DCL-128 or of its round keys beyond the assumption that HMAC-SHA-256 behaves as a PRF keyed by the secret `K_T` and as an extractor keyed by the public salt (assumptions inherited from HKDF, not proved here). No resistance to related-key, slide, differential or linear analysis of the cipher is claimed; independent round keys remove key-side relations only. No constant-time or side-channel claim for the DCL layer. Zeroization is best effort.
