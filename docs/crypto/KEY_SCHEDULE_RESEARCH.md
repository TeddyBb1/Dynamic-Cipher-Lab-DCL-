# DCL-128 key schedule and integration boundary (M06 questions 4 and 5, design only)

Status: proposal for external review, 2026-12-19. Nothing here is implemented, frozen or recorded as an ADR. Nothing here is a security claim.

> DCL-128 is an experimental, unaudited research construction. This document specifies no new primitive. It composes standard, already-reserved building blocks (HKDF-SHA256, AES-256-GCM, ChaCha20-Poly1305) and says what that composition does and does not give.

Related documents: [M06_RESEARCH_PROPOSAL.md](M06_RESEARCH_PROPOSAL.md) (questions 4 and 5), [SECURITY_MODEL.md](SECURITY_MODEL.md) sections 1, 4, 5, 7, 8, [DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md) sections 5.5 and 6, [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) section 3.7, [DECISIONS.md](DECISIONS.md) ADR-014, ADR-015, ADR-018, [GENERATOR_V1_SPECIFICATION.md](GENERATOR_V1_SPECIFICATION.md).

## 1. Facts the design starts from

| Fact | Source in this repository |
| :--- | :--- |
| `XorRoundKey` (code 5) takes no parameters; `K[k]` is the 16-byte subkey of the k-th `XorRoundKey` in profile order; how `K[k]` is obtained is unspecified | DCL128_SPECIFICATION 5.5, 6 |
| Generated profiles (V1 to V4) have 8 rounds of 5 descriptors, in order `XorRoundKey`, `SubstituteBytes`, then `PermuteBytes`, `RotateWords32`, `MixColumnsGf256` in a per-round shuffled order. So there are 8 round keys and **no key addition after the last linear layer** | GENERATOR_V1 section 4 step F; GENERATOR_V3 section 3 |
| A valid profile has 1 to 32 rounds, at most 256 transformations, at least one `XorRoundKey`; the number n of `XorRoundKey` descriptors is therefore 1 to 256 | SECURITY_MODEL section 6; validator rule `MissingKeyMixing` |
| Master key: exactly 32 bytes, per-file salt 32 bytes, 12-byte nonce, subkeys by `HKDF.DeriveKey(SHA256, masterKey, output, salt, info)`; reserved labels `"DCL-128/v1/aead" ‖ mode ‖ aeadId` (32 bytes) and `"DCL-128/v1/transform"` (length left to this specification) | SECURITY_MODEL section 4 |
| The profile stream is `HMAC-SHA256(seed, "DCL-128/v1/profile" ‖ UInt32BE(counter) ‖ 0x01)`; the seed is public and never a key | ADR-018, GENERATOR_V1 section 3 |
| The profile, generator and seed are public; only the master key is secret | SECURITY_MODEL sections 2, 10 |
| `XorRoundKeyTransformation` copies its 16-byte subkey and zeroes it on `Dispose`; the pipeline creator owns the lifetime | ADR-014, ADR-015 |

## 2. Requirements and threat model (question 4)

### 2.1 Attacker

The attacker model of SECURITY_MODEL section 2 applies: full knowledge of design, profile and seed; chosen plaintexts; chosen containers. For the key schedule alone, add:

- **Known and chosen round keys of other containers.** Compromise of one container's transform subkey (or of a few round keys) must not reveal the master key or the keys of other containers.
- **Related master keys.** The attacker may know that two master keys differ by a chosen difference (a flipped bit, an incremented counter). This is the standard related-key setting. It is realistic here only if a caller derives master keys carelessly; the library cannot prevent that, but the schedule must not turn a chosen master-key relation into a usable relation between round keys.
- **Chosen salt.** In Experimental mode the salt in the header can be rewritten by anyone; in Protected mode it is in the AAD. The schedule must stay sound for any salt value, because the salt is public.

### 2.2 Requirements

| ID | Requirement | Rationale |
| :--- | :--- | :--- |
| KS-R1 | Round keys are pairwise computationally independent and independent of the master key, as seen by an attacker who does not know the master key (PRF-style behaviour of the KDF). | Removes algebraic structure between `K[i]` and `K[j]`, so related-key and slide-style analyses of the inner layer cannot start from a key relation. |
| KS-R2 | One-wayness: knowing any set of round keys does not reveal the transform subkey or the master key. | An AES-style schedule is invertible (section 3.2); a leak of one round key would reveal the rest. |
| KS-R3 | Related master keys produce unrelated round-key sets. | Related-key resistance of the schedule (not of the cipher). |
| KS-R4 | Domain separation: round keys, the AEAD key and the profile stream never come from the same (PRK, info) pair, and no pair can be confused with another by concatenation ambiguity. | SECURITY_MODEL section 4: a compromise of the DCL-128 subkey reveals nothing about the AEAD subkey. |
| KS-R5 | No key reuse between the seed stream and the round keys. The seed is public and is an HMAC key only in the profile stream; no secret is used as a seed and no seed is used as a PRK of the key schedule. | The seed stream is public by construction (ADR-018). |
| KS-R6 | Generic in n: the schedule supplies n keys for any n from 1 to 256, and `K[k]` must not be silently shared between profiles with different n. | The profile decides n; the schedule must follow it. |
| KS-R7 | Deterministic and cross-platform: BCL primitives only, byte-exact reproducible, independent oracle possible. | Same method as M03 to M05 (ADR-031). |
| KS-R8 | Lifetime: key material is zeroed after use (SECURITY_MODEL section 4); the schedule never logs or prints it. | ADR-014. |
| KS-R9 | No new primitive and no claim beyond what the standard KDF gives. | Proposal, Method and Out of scope sections of M06_RESEARCH_PROPOSAL. |

### 2.3 Related keys, weak keys, independence, slide and symmetry

**Related keys.** If the round keys are HKDF outputs, a related-key attack on the inner layer needs a known relation between round keys, such as `K[i] xor K[j] = delta` for chosen master keys. Under a PRF assumption for HMAC-SHA-256 (an assumption, not proved here) the attacker gets no such relation. This removes the key-schedule weakness class; it says nothing about related-key behaviour of the cipher for round keys the attacker could choose directly, which is outside the model because round keys are never an input.

**One relation survives any schedule.** Because the first operation of every generated profile is `XorRoundKey`, the pair (plaintext block P, round key `K[0]`) enters the state only through `P xor K[0]`. For an attacker who may choose both, `(P xor d, K[0] xor d)` give the same state. With a PRF schedule `K[0]` cannot be chosen, so this is a property of the first layer, not of the schedule; it is listed so no analysis treats `K[0]` as 128 bits of independent protection against known-plaintext analysis of the first round.

**Weak keys.** The only key-dependent operation is a XOR. There are no key-dependent tables, so Blowfish-style weak keys from key-dependent S-box collisions (RESEARCH_REFERENCES, source 3, SEARCH-ONLY there) do not arise from the key. Weak classes in this project come from the profile (hypothesis H4), independent of the key. Special values: `K[k] = 0` makes that layer the identity. With 128-bit pseudorandom keys the probability is about 2^-128 per key and the design does **not** reject such keys, because rejection would add a dependency between round keys and complicate the oracle. The same applies to equal round keys.

**Round-key independence versus dependence.**

| Choice | Effect |
| :--- | :--- |
| Independent (PRF) keys, baseline | 8 x 128 = 1024 bits of round-key material from a 256-bit master key. Analyses of the inner layer may assume independent round keys (the usual idealisation), at the price that the effective key space is 2^256 at most, never 2^1024. |
| Dependent keys (algebraic schedule, for example rotations or shifts of the master key) | Cheaper, but creates the structure that related-key and slide attacks use. Not proposed. |

**Slide and symmetry between rounds.** Slide attacks need rounds that are identical and keys that repeat with a short period. Here:

- the 8 rounds of a generated profile have different S-box tables, matrices, rotations and usually different orders, so the round function is not self-similar (probability of two equal random rounds is negligible, but distinct seeds and rounds are **not guaranteed** distinct, and manual profiles (generator version 0) may repeat rounds on purpose);
- the round keys are independent, so even for a manual profile with identical rounds the key sequence has no period, except with probability about 2^-128 per pair.

What remains: every generated round has the same shape (key XOR, one S-box layer, one linear layer), and the same transformation types are reused; any structural invariant shared by all instances of that shape is outside the schedule's control. The key schedule removes key-side symmetry only.

**No final key addition.** After `K[7]` the round still applies an S-box layer and a linear layer, both public and invertible. An attacker who sees the output can invert them without any key, so the last S-box layer and last linear layer add no key-dependent work against an observer of the output, and only 7 of the 8 S-box layers sit between two unknown key additions. This is a property of the generated profile layout, not of the schedule. A trailing `XorRoundKey` (n = 9, 144 bytes) would need a new generator version; the schedule in section 3 is generic in n, so it would not change.

### 2.4 Key size choices

| Item | Choice | Reason and limit |
| :--- | :--- | :--- |
| Master key | 256 bits (existing rule) | Matches HKDF-SHA256 and AES-256-GCM; no new length. A 128-bit master key is not proposed: nothing here would gain from it and the outer AEAD uses 256-bit keys. |
| Transform subkey `K_T` | 256 bits | One HMAC-SHA-256 output; used as PRK of the expansion step. |
| Round key | 128 bits | Equals the block size (16-byte `XorRoundKey`). |
| Round-key material | 16 n bytes | 128 bytes for n = 8; at most 4,096 bytes for n = 256, well under the RFC 5869 limit of 255 x 32 = 8,160 bytes. |

Security level claimed for the cipher: none. The numbers above are sizes, not strengths. A 128-bit block also has the usual birthday limits in any mode; the mode is not specified here (M06 engine) and is not argued.

## 3. Construction (baseline) and alternatives

### 3.1 Baseline KS-1: two-level HKDF with the round index in `info`

Notation: `HKDF-Extract(salt, IKM)` and `HKDF-Expand(PRK, info, L)` as in RFC 5869 with HMAC-SHA-256 (HashLen = 32); `||` is concatenation; `U16(x)` is a 2-byte big-endian integer (the generator already uses big-endian counters).

1. `K_T = HKDF-Expand-with-Extract(salt, masterKey, info = "DCL-128/v1/transform", L = 32)`. This is exactly the `HKDF.DeriveKey` call and label already reserved in SECURITY_MODEL section 4, with the length now fixed at 32 bytes. `salt` is the per-file 32-byte salt.
2. For k = 0 .. n-1: `K[k] = first 16 bytes of HKDF-Expand(K_T, info = "DCL-128/v1/roundkeys" || U16(k) || U16(n), L = 16)`.

Properties:

- `K_T` is itself a PRF output, so it is uniformly distributed under the PRF assumption and may be used directly as the PRK of step 2 (RFC 5869 allows skipping Extract when the key is already uniform; Microsoft's `HKDF` page says the same, source S3).
- Each `K[k]` is bound to its index and to n (KS-R6): changing n changes every key.
- Labels are fixed-length ASCII (both 20 bytes) followed by fixed-width integers, so no `info` string is a prefix of another with a different parse (KS-R4).
- `K_T` and the AEAD key come from the same master key and salt but different `info`; the AEAD label additionally carries mode and AEAD id (SECURITY_MODEL section 4).

Exact length arithmetic.

| Quantity | Value |
| :--- | :--- |
| HMAC-SHA-256 output, HashLen | 32 bytes |
| Round keys for n = 8 | 8 x 16 = 128 bytes |
| Blocks if all keys came from one expansion (variant KS-1b below) | ceil(128 / 32) = 4 blocks T(1)..T(4), counters 0x01 to 0x04 |
| HMAC calls in step 2 of KS-1 | 8 (one block T(1) each; 16 of the 32 bytes of each block are discarded) |
| HMAC calls in step 1 | 1 for Extract plus 1 for Expand (L = 32 is one block), i.e. 2 |
| Total HMAC calls for n = 8 | 10 for KS-1; 6 for KS-1b |
| RFC 5869 maximum | L <= 255 x HashLen = 8,160 bytes (510 round keys); n <= 256 needs 4,096 bytes |

Variant **KS-1b** (bulk): step 2 replaced by one call `OKM = HKDF-Expand(K_T, info = "DCL-128/v1/roundkeys" || U16(n), L = 16 n)` and `K[k] = OKM[16 k .. 16 k + 15]`. Four HMAC blocks for n = 8; `K[2j]` and `K[2j+1]` are the two halves of one HMAC output, which is fine under the PRF assumption but makes the index only implicit (position in the stream). KS-1 is proposed as the baseline because the index is explicit in `info`, each key has its own domain-separated call, and the oracle is simpler to mutate-test; the cost (10 instead of 6 HMAC calls per container) is negligible against the 64 MiB limit. The choice is an open question (section 6).

Domain separation, summarised:

| Stream | Key (PRK) | Public/secret | `info` (HMAC input before counter byte) |
| :--- | :--- | :--- | :--- |
| Profile stream | seed (32 bytes, public, random) | public | `"DCL-128/v1/profile" || UInt32BE(counter)` (existing) |
| `K_T` | HKDF-Extract(salt, master) | secret | `"DCL-128/v1/transform"` |
| Round key k | `K_T` | secret | `"DCL-128/v1/roundkeys" || U16(k) || U16(n)` |
| AEAD key | HKDF-Extract(salt, master) | secret | `"DCL-128/v1/aead" || mode || aeadId` |

Rules that make KS-R4 and KS-R5 hold: seed and salt are drawn independently from `RandomNumberGenerator`; the seed is never derived from the master key or `K_T`, and neither is ever used as a seed; labels are never reused across rows; `K_T` is used only as a PRK for round keys (compare the key-hierarchy rule of SP 800-108, source S4).

### 3.2 Alternatives

| Alternative | Verdict |
| :--- | :--- |
| **AES-style key schedule** (word rotation, S-box on words, round constants, linear recurrences) | Not proposed. It is designed for AES's own round function and key sizes; it is invertible, so one round key reveals the others (violates KS-R2); it would be a new, home-made schedule around DCL-128's unrelated profile-dependent S-boxes (violates KS-R9); and it is the kind of linear key relation that related-key analysis targets. I did not open a source on AES related-key attacks this session, so I give this as reasoning, not as a citation. |
| **HKDF-Expand with HMAC-SHA-256** (baseline) | Standard, available in .NET `HKDF`, already used for the AEAD key and the profile stream, so one primitive set and one oracle approach. |
| **SP 800-108 KDF in counter mode with HMAC** | Equivalent in spirit (PRF in counter mode with label and context); HKDF-Expand is the same PRF-with-counter pattern. SP 800-108 Rev. 1 lists HMAC, CMAC and KMAC as PRFs and describes label and context fields (S4). Not adopted separately: HKDF is already in the project and `HKDF.Expand` is in the BCL. |
| **KMAC128 / KMAC256 (SP 800-185) or cSHAKE** | `System.Security.Cryptography.Kmac128` exists in .NET 9, 10 and 11 and has `HashData` and `IsSupported`, which "indicates whether the algorithm is supported on the current platform" (S5, S6). The project targets net10.0, but support is platform-dependent, so the same container could fail to decrypt on a platform where `IsSupported` is false (violates KS-R7). I did not open a page for cSHAKE: the `CShake128` documentation URL returned 404, so availability of cSHAKE in .NET is **unverified**. Verdict: only as a future alternative behind an `IsSupported` check and a new KDF version; not the baseline. |
| **Direct truncation of the master key, or `K[k] = HMAC(master, k)` without a transform subkey** | Not proposed. Gives no separate `K_T` object to zeroize and breaks the already reserved label scheme. `HMAC(K_T, ...)` per round is what KS-1 does through Expand. |

### 3.3 What is and is not claimed

Claimed (engineering statements):

- the construction is a composition of RFC 5869 operations with distinct labels, specified exactly enough to be reproduced byte for byte;
- if HMAC-SHA-256 behaves as a PRF and the master key is uniform and secret, the round keys are pseudorandom and independent of each other for the attacker; that is an assumption inherited from the primitive, not a result proved here.

Not claimed: any security of DCL-128, any resistance to differential, linear, algebraic, related-key or slide attack of the cipher, any key-recovery bound, any statement about full 8-round or 7-round behaviour, constant-time behaviour, or suitability for production. HKDF-Expand with a high-entropy PRK is a key-derivation function; using it as a block-cipher key schedule is a design choice with no security proof for the resulting cipher.

## 4. Integration boundary (question 5)

### 4.1 Principle

The experimental cipher is never the only protection of anything. In Protected mode the outer standard AEAD supplies confidentiality and integrity; DCL-128 adds **zero** security (SECURITY_MODEL section 1) and Protected mode must remain sound if the inner layer were the identity function. The experimental layer is optional.

### 4.2 Layers

```
plaintext
  -> [optional inner layer]  padding, then DCL-128 engine with round keys K[0..n-1]   (experimental, no claim)
  -> [outer layer]           AES-256-GCM or ChaCha20-Poly1305 over the inner output,
                             AAD = exact header bytes                                  (standard, all guarantees)
  -> container
```

| Aspect | Contract |
| :--- | :--- |
| Order on encrypt | pad, inner DCL-128 (if enabled), outer AEAD. The AEAD is always outermost. |
| Order on decrypt | bounded public parse, policy check, derive AEAD key, **verify tag and decrypt first**, only then derive `K_T`, decode and validate the authenticated profile, run the inner inverse, remove padding (SECURITY_MODEL section 5). `K_T` and round keys are not derived before the tag verifies. |
| Inner layer off | Allowed. The container records it in an authenticated header field. The AEAD alone then protects the data. |
| Key separation | AEAD key and `K_T` from the same master key and the same fresh salt, different `info` (section 3.1). Round keys come only from `K_T`. |
| AEAD key | `HKDF-DeriveKey(SHA256, master, salt, "DCL-128/v1/aead" || mode || aeadId, 32)` (existing). |
| Nonce | 12 bytes from `RandomNumberGenerator`, one AEAD call per container, fresh salt per container so each AEAD key is used for one message (existing SECURITY_MODEL rule). Never derived from the seed or `K_T`, never a counter shared across files. The inner layer does not use the AEAD nonce. If the future M06 mode needs an IV or tweak, it must be a separately named random header field or a separately labelled HKDF output (new label under `K_T`), authenticated in the AAD; it must not be a second use of the nonce. |
| AAD | Exact header bytes as read, including mode, AEAD id, inner-layer flag, generator version, seed, salt, nonce, profile block, n, ciphertext length. Everything that changes how the inner layer or schedule decodes is authenticated, in particular n and the profile (which fixes n). |
| Profile and seed | Public and authenticated; the seed is not key material (section 3.1). |
| Experimental mode (no AEAD) | Allowed only as labelled in SECURITY_MODEL section 1. Round keys are derived with the same schedule and the mode byte distinguishes it; no confidentiality or integrity is claimed and the container, API and UI must say so. Whether the mode byte also enters the `K_T` label is an open question (section 6). |
| Failure behaviour | Fail closed. Public outcomes remain "format rejected" (before any key use) and "decryption failed" (after key use: tag, profile validation, inner inverse, padding, a key-schedule length mismatch). One exception type and message; no output; buffers, `K_T` and round keys zeroed in `finally`. No retry as Experimental, no algorithm switch (SECURITY_MODEL sections 7, 8). |
| Round-key handling | `XorRoundKeyTransformation` instances receive a 16-byte span each, copy it and zero on `Dispose` (ADR-014); the schedule's temporary buffers (`K_T`, 16 n bytes) are zeroed immediately after the pipeline is built. Round keys never leave the library. |

### 4.3 What the boundary guarantees and what it does not

Guaranteed by the boundary (provided the AEAD is used as specified): any modification, truncation, reordering or forgery of the container in Protected mode is detected before the inner layer or the profile decoder runs, so on decrypt the inner layer runs only on data that has passed AEAD authentication; on encrypt it processes the caller's plaintext, which may be attacker-influenced. Not guaranteed: that the inner layer is correct, secure, constant-time or free of plaintext-dependent timing (accepted research risk, SECURITY_MODEL section 2); key commitment (non-goal); anything in Experimental mode.

## 5. Proposed test plan and acceptance criteria

All vectors below must come from an implementation that does not share code with the C# one.

### 5.1 Plan

| ID | Test | Method |
| :--- | :--- | :--- |
| T1 | HKDF primitive correctness | RFC 5869 Test Case 1 (SHA-256): PRK `077709362c2e...c2b3e5` and the 42-byte OKM `3cb25f25faac...865`; add Test Cases 2 and 3 copied from the RFC at implementation time. Run the project's `HKDF.Extract` and `HKDF.Expand` against them. |
| T2 | Known answers for the schedule | Vectors section 5.2, generated by Python `hmac` and `hashlib` from a hand-written Expand loop (not a library HKDF), then compared with the C# schedule. The oracle script is stored with the other M06 oracle code. |
| T3 | BCL vs manual loop | `HKDF.Expand` equals the manual T(i) loop for L = 16, 32, 33, 128, 4,096 and for the maximum 8,160. |
| T4 | Properties | For n = 8 and for random keys: all `K[k]` pairwise different; flipping any bit of master key or salt changes every `K[k]`; `K[k]` for the same `K_T` and different n are different (KS-R6); round keys never equal the AEAD key or a profile-stream block for the same inputs; an equal-seed-and-`K_T` call is rejected by construction (the seed type is separate). |
| T5 | Bounds | n = 0 and n > 256 rejected; n = 1 and n = 256 work; `U16` encoding at k = 255 and 256 checked (catches a one-byte index). |
| T6 | Mutation tests | Oracle variants that must be caught by T2: swapped endianness of k or n, n omitted, k omitted, label changed by one byte, counter byte start changed, taking the last 16 instead of the first 16 bytes, using the master key as PRK instead of `K_T`, reusing the AEAD label. Every mutant must make at least one KAT fail. |
| T7 | Integration order | With an AEAD in the loop: tag failure runs no schedule, no profile decode, no inner inverse (spy or counter in tests); the single public exception; zeroed buffers. |
| T8 | Layering soundness | With the inner layer replaced by identity, Protected-mode round trip, tamper and truncation tests behave the same as with the experimental layer. |
| T9 | Lifetime | All round-key buffers zeroed after pipeline build and after `Dispose`; key bytes never appear in `ToString`, exceptions or logs. |
| T10 | Cross-implementation check | A script in the style of `crosscheck_m05.py` compares C# and Python round keys for at least 1,000 random (master, salt, n) triples; 0 discrepancies. |

### 5.2 Draft known-answer vectors

Computed in this session with Python 3 (`hmac`, `hashlib`, own Expand loop) from synthetic inputs. They are drafts: one implementation produced them, and they become KATs only after T2 and T10 pass against an independent C# result. Inputs are test data, not keys.

- master key = bytes `00 01 02 ... 1f`
- salt = bytes `80 81 ... 9f`
- `K_T` = HKDF(SHA-256, salt, master, info `"DCL-128/v1/transform"`, L 32) = `0ff80b0b069dd7021ed94830d8d68b1f77e2c4385f84adcf997876d187201117`

KS-1, n = 8, info `"DCL-128/v1/roundkeys" || U16(k) || U16(8)`:

| k | `K[k]` (16 bytes) |
| :--- | :--- |
| 0 | `46eceb42c4738a9bfc8e77138b1d2b0c` |
| 1 | `0e94d43e63eab3b74a5285e586ff0e74` |
| 2 | `05cf53c2e221aef26fb1c97058b6b349` |
| 3 | `ffe3ada63779c08bcbd6ed8661af19b3` |
| 4 | `f1a2021c61e1a253fb4affac414419c2` |
| 5 | `92f0da3fdebb734624bc0e9a7b5654f1` |
| 6 | `10f89456a5c17c3f90fd5e1145a89abc` |
| 7 | `dbeb18e338b4eb3c81ec10f58bf42322` |

KS-1b, n = 8, `OKM = HKDF-Expand(K_T, "DCL-128/v1/roundkeys" || U16(8), 128)` (first 32 bytes): `d29e555c77795b184acd4535b65f0c0876155044077a863ed9334344333d8861` (corrected after review C: the first draft value was the output for the bare label without `U16(n)`, so it contradicted the formula and would not have caught an "n omitted" mutant; recomputed with Python hmac/hashlib, still a draft until a C# implementation agrees). Full 128 bytes to be regenerated by the oracle; they are not needed to decide the variant.

The same script reproduced RFC 5869 Test Case 1 (PRK and OKM equal the values the RFC gives, see source S1).

### 5.3 Acceptance criteria

1. T1 to T6 and T10 pass with 0 discrepancies; T4 and T5 pass on at least 10,000 random inputs.
2. Every mutant of T6 is detected (mutation score 100 percent for the listed mutants).
3. The C# schedule uses only BCL `HKDF`/`HMAC` primitives; no custom KDF, no `System.Random`.
4. T7 to T9 pass, and `SECURITY_MODEL.md`, `DCL128_SPECIFICATION.md` section 6 and this document agree on labels, lengths and order before any code is merged (SECURITY_MODEL section 13).
5. The text of the M06 report contains the non-claims of section 7 and no statement that implies security of the cipher.
6. Label strings, `U16` encoding, n limits and vectors are frozen under a new key-schedule version identifier; any later change is a new version (as for generators).

## 6. Open questions

1. **KS-1 or KS-1b.** Explicit index in `info` (10 HMAC calls) or bulk expansion (6 calls)? The proposal prefers KS-1; no security argument here separates them.
2. **Does the transform label carry mode and AEAD id?** SECURITY_MODEL puts them in the AEAD label only. Adding them to `K_T`'s `info` would also separate Experimental from Protected derivations for the same salt, at the cost of changing the reserved label text.
3. **Final key addition.** Should a new generator version append a trailing `XorRoundKey` (n = 9)? This is a profile question (M06 question 1) and is independent of the schedule.
4. **Inner-layer IV or tweak.** Does the M06 engine mode need one, and from which label?
5. **Round-count binding.** Binding n in `info` duplicates what the authenticated profile already fixes in Protected mode; is it worth the extra bytes in Experimental mode only? (Proposed: yes, cheap and uniform.)
6. **Password input** (future format version): a PBKDF2 stage would replace the master key; does the schedule stay unchanged? Proposed yes, nothing else touched.
7. **Alternative KDFs** (KMAC, cSHAKE): wait for confirmation of availability and platform support in the target runtime and a versioning path.
8. **Seed independence rule.** Is "seed from `RandomNumberGenerator`, never from key material" enough, or should the profile stream label include a salt-free marker proving it cannot be confused with a keyed stream? (Currently the two use different keys and labels.)
9. **ADR numbering.** If accepted, this would become two new ADRs (numbers after ADR-035, which M06 used for the generator V4 work): round keys by two-level HKDF with index and n in `info`, and the layered contract (AEAD outermost, tag before schedule). Not recorded here.

## 7. Explicit non-claims

- No security, confidentiality, integrity or authenticity is claimed for DCL-128, its round layout, its 8 rounds, or its key schedule.
- The PRF behaviour of HMAC-SHA-256 and the uniformity of the master key are assumptions; nothing here proves either.
- Independent round keys do not imply resistance to differential, linear, algebraic, related-key or slide attacks of the cipher; they remove key-side relations only.
- No claim of novelty. HKDF-based key derivation and layered AEAD containers are standard practice; no prior-art search of key schedules for experimental ciphers was done.
- No performance, side-channel or constant-time claim; no key-commitment claim; no post-quantum claim.
- The draft vectors are not independent evidence until cross-checked.
- Zeroization is best effort in managed memory.

## 8. Sources

Opened this session (WebFetch, 2026-12-19). Statements marked "summary" were read through the fetch tool's page summary, not verbatim.

| ID | URL | Supports |
| :--- | :--- | :--- |
| S1 | https://www.rfc-editor.org/rfc/rfc5869 | Definition of HKDF-Expand: `T(i) = HMAC(PRK, T(i-1) || info || i)`, `L <= 255 x HashLen`, counter one octet (summary); `info` binds derived keys to context and should be independent of the IKM (summary); salt is optional and non-secret (summary); Test Case 1 for SHA-256 (PRK and OKM values), which I reproduced independently with Python `hmac` |
| S2 | https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final | SP 800-108 Rev. 1 (Aug 2022, updated 2024): KDFs from pseudorandom functions HMAC, CMAC, KMAC (landing page abstract) |
| S4 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf | Text extracted from the PDF: Label identifies the purpose of derived keying material; Context holds information related to it; in a key hierarchy only designated key-derivation keys derive lower-level keys and shall not be used for anything else (supports the rule that `K_T` is used only as a PRK for round keys) |
| S3 | https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.hkdf | .NET `HKDF` exists for .NET 5 to 11 with `DeriveKey`, `Extract`, `Expand(HashAlgorithmName, prk, output, info)`; when IKM is already uniformly random, Extract may be skipped and the master key used as PRK |
| S5 | https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.kmac128 | `Kmac128` (SP 800-185) exists in .NET 9, 10, 11; has `IsSupported` and `HashData` |
| S6 | https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.kmac128.issupported | `IsSupported` is true only if the algorithm is supported on the current platform (the page gives no platform list) |
| S7 | https://csrc.nist.gov/pubs/sp/800/56/c/r2/final | SP 800-56C Rev. 2 landing page only (title, August 2020, key derivation in key establishment, extraction-then-expansion keywords); the PDF was not read, so no technical statement is taken from it |

Could not open or not checked: the `CShake128` documentation page (HTTP 404), so cSHAKE availability in .NET is unverified; SP 800-185 itself; the full text of SP 800-56C; any paper on AES key-schedule or related-key attacks; RFC 5116 and RFC 8439 were not reopened this session, so they are not cited here (RESEARCH_REFERENCES.md lists them as opened on an earlier date). The only repository documents read are those named in the header.
