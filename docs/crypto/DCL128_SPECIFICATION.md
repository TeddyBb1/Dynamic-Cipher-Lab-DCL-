# DCL-128 specification (M01 draft; transformation implementations added in M02)

Status: **DRAFT**, M01 level · Date: 2026-12-17 · Specification version: 0.1 (not frozen)

> **No cipher is implemented, and no security claim is made.** This draft specifies the data model and the semantics of the building blocks of DCL-128. It does not specify a complete cipher: the key schedule, the round composition, key derivation, the mode of operation and the container are not specified (section 6). DCL-128 is experimental and has not been cryptanalyzed or audited. Nothing here claims that DCL-128 is secure, novel, or better than AES or ChaCha20.

Related documents: [ARCHITECTURE.md](ARCHITECTURE.md) (design and component view), [DECISIONS.md](DECISIONS.md) (reasons), [SECURITY_MODEL.md](SECURITY_MODEL.md) (security boundaries), [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md) (what remains to be done), [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) (API available today).

Where this draft and the library disagree, the library's validated behaviour and its tests are the reference for M01 items, and this draft must be corrected. The key words MUST and MUST NOT describe requirements on profiles and implementations.

## 1. Scope

| Specified in this draft | Not specified yet (section 6) |
| :--- | :--- |
| 128-bit block and state layout | Key schedule and subkey generation |
| Profile structure and limits | Round composition rules and the generator |
| Catalogue v1: five transformations, forward and inverse semantics | Key derivation (KDF) details |
| Invariants of reversibility | Mode of operation, padding, multi-block handling |
| Profile encoding DCLP v1 and fingerprint | `.dcl` container, authentication, nonces |

```mermaid
flowchart LR
    subgraph Spec[This draft]
        S[State, 16 bytes] --> T[Catalogue v1]
        T --> P[Profile]
        P --> E[DCLP v1 encoding]
        E --> F[Fingerprint]
    end
    subgraph Open[Not yet specified]
        KS[Key schedule]
        RC[Round composition]
        KDF[KDF]
        MO[Mode, padding]
        CT[.dcl container]
    end
    P -. needs .-> KS
    P -. needs .-> RC
    KS -. needs .-> KDF
    MO -. needs .-> P
    CT -. needs .-> MO
```

## 2. Notation

| Symbol | Meaning |
| :--- | :--- |
| `s[0..15]` | The 16 bytes of the state |
| `^` | Bitwise XOR |
| `GF(2^8)` | The field of 256 elements with the reduction polynomial x^8 + x^4 + x^3 + x + 1 (0x11B), as in FIPS 197. Addition is XOR. |
| `F`, `F^-1` | `Forward` and `Inverse` of a transformation |
| All counts and indices | 0-based unless stated |

## 3. State and block

The block size is 128 bits. The state is 16 bytes, `s[0]` to `s[15]`. How input data is loaded into the state and how longer data is split into blocks belong to the mode of operation, which is not specified yet (section 6).

The state is also viewed in two ways.

- **Columns:** column `c` (0 to 3) is the four bytes `s[4c]`, `s[4c+1]`, `s[4c+2]`, `s[4c+3]`.
- **Words:** 32-bit word `w` (0 to 3) is the same four bytes read **little-endian**: `s[4w]` is the least significant byte.

```mermaid
flowchart LR
    subgraph C0[Column / word 0]
        a0[s0] --- a1[s1] --- a2[s2] --- a3[s3]
    end
    subgraph C1[Column / word 1]
        b0[s4] --- b1[s5] --- b2[s6] --- b3[s7]
    end
    subgraph C2[Column / word 2]
        c0[s8] --- c1[s9] --- c2[s10] --- c3[s11]
    end
    subgraph C3[Column / word 3]
        d0[s12] --- d1[s13] --- d2[s14] --- d3[s15]
    end
```

A transformation takes the 16-byte state and replaces it in place with a 16-byte result. A transformation operating on any other length is outside this specification; the library's contract rejects it with `ArgumentException` (`IReversibleTransformation`).

## 4. Profile model

A profile is explicit, public data. It holds no key material.

| Field | Type | Rule |
| :--- | :--- | :--- |
| Generator version | `ushort` | 0 marks a manual profile (no seed). 1 names the (not yet implemented) generator version 1. The validator accepts only 0 and 1 (`ProfileLimits.SupportedGeneratorVersions`); any other value is rejected, although the DCLP v1 decoder can still read any `ushort`. |
| Seed | bytes | 0 bytes if the generator version is 0, otherwise exactly 32 bytes |
| Rounds | ordered list | 1 to 32 rounds |
| Round | ordered list of transformation descriptors | 1 to 8 descriptors |
| Descriptor | type code and parameter bytes | Type from the catalogue; parameter length exact per type (at most 256) |

The function of a profile is the composition of all its transformations in order: the first transformation of the first round is applied first, the last transformation of the last round last. **Rounds only group transformations** for analysis; a round has no semantics of its own.

A profile MUST contain at least one `XorRoundKey` descriptor. The generator version and seed record provenance. Decoding and validation never run the generator ([DECISIONS.md](DECISIONS.md) ADR-003).

```mermaid
flowchart TB
    P[Profile<br/>generator version, seed] --> R0[Round 0]
    P --> R1[Round 1]
    P --> Rn[Round n-1, n at most 32]
    R0 --> T00[Descriptor 0]
    R0 --> T01[Descriptor 1]
    R0 --> T0m[Descriptor m-1, m at most 8]
```

## 5. Transformation catalogue v1

Type codes are fixed and append-only. A code is never reused or renumbered. An unknown code is rejected, never skipped.

| Code | Name | Parameters (bytes) | Validity rule |
| :--- | :--- | :--- | :--- |
| 0 | Unspecified | none | Never valid |
| 1 | SubstituteBytes | 256 | Permutation of 0..255, not the identity |
| 2 | PermuteBytes | 16 | Permutation of 0..15, not the identity |
| 3 | RotateWords32 | 4 | Each value 0 to 31, not all zero |
| 4 | MixColumnsGf256 | 16 | Row-major 4x4 matrix over GF(2^8), invertible, not the identity |
| 5 | XorRoundKey | 0 | None |

The "not the identity" rules are correctness rules: a descriptor that does nothing would misrepresent the profile. Quality criteria (for example differential uniformity of a table, or whether a matrix is MDS) are not validity rules; they are research measurements ([DECISIONS.md](DECISIONS.md) ADR-004).

### 5.1 SubstituteBytes (code 1)

Parameter `P[0..255]` is a permutation of 0..255.

- Forward: for every `i` in 0..15, `s[i] = P[s[i]]`.
- Inverse: `s[i] = Pinv[s[i]]`, where `Pinv[P[x]] = x`.
- Bijection: a byte permutation applied to every byte independently.

### 5.2 PermuteBytes (code 2)

Parameter `p[0..15]` is a permutation of 0..15.

- Forward: `out[i] = in[p[i]]` for every `i`.
- Inverse: `out[p[i]] = in[i]` for every `i`.
- Bijection: a reordering of byte positions.

### 5.3 RotateWords32 (code 3)

Parameters `r[0..3]`, each 0 to 31, not all zero.

- Forward: word `w` (little-endian) is rotated **left** by `r[w]` bits.
- Inverse: word `w` is rotated **right** by `r[w]` bits.
- Bijection: a rotation permutes bit positions inside a word.

Illustration (derived by hand from the definition, not produced by running code): with `r[0] = 8` and bytes `s[0..3] = 01 00 00 00` (word value 0x00000001), the forward result is word value 0x00000100, bytes `00 01 00 00`.

### 5.4 MixColumnsGf256 (code 4)

Parameter `M[0..15]` is a 4x4 matrix over GF(2^8) stored row-major: `M[4*row + col]`. It MUST be invertible and MUST NOT be the identity matrix.

- Forward: each column `x = (s[4c], s[4c+1], s[4c+2], s[4c+3])` is replaced by `x' = M * x`, that is `x'[row] = XOR over col of GF(M[4*row+col] * x[col])`.
- Inverse: the same operation with `Minv`, the inverse of `M` over GF(2^8).
- Bijection: an invertible linear map applied to each column independently.

### 5.5 XorRoundKey (code 5)

No parameters.

- Forward and inverse: `s = s ^ K[k]`.
- `K[k]` is the k-th 16-byte subkey, where `k` is the 0-based position of this descriptor among all `XorRoundKey` descriptors in profile order.
- Bijection: XOR with a constant is its own inverse.

How `K[k]` is obtained is **not specified yet** (section 6). Subkeys are never part of a profile.

**Implementation status (M02).** All five transformations are implemented in `DCL.Cryptography.Transformations` and verified as described in [VERIFICATION_METHODOLOGY.md](VERIFICATION_METHODOLOGY.md); see [TRANSFORMATION_CATALOGUE.md](TRANSFORMATION_CATALOGUE.md) and [MATHEMATICAL_FOUNDATIONS.md](MATHEMATICAL_FOUNDATIONS.md). The semantics above did not change.

## 6. Not yet specified

These items are open. Nothing in this draft or in the library defines them, and no implementation may assume a value.

| Item | State | Planned milestone |
| :--- | :--- | :--- |
| Key schedule | How the 16-byte subkeys `K[0..n-1]` are produced from a key. [SECURITY_MODEL.md](SECURITY_MODEL.md) section 4 reserves an HKDF-SHA256 label for the transform subkey and leaves its length to this specification. The relation between the number of `XorRoundKey` descriptors and the subkey material is not defined. | M06, M07 |
| Round composition | Which transformations a round contains, in which order, how many rounds, and whether a nonlinear and a linear layer are mandatory. The catalogue permits any order and combination within the limits. | M03 to M06 |
| Profile generator | The deterministic algorithm that maps a generator version and a seed to a profile. [SECURITY_MODEL.md](SECURITY_MODEL.md) section 9 describes a design intent (HKDF-Expand stream, rejection sampling, Fisher-Yates); it is not implemented or frozen. | M03 |
| Acceptance filters | Thresholds for substitution tables and mixing layers beyond bijectivity (hypotheses H1 to H3) | M04, M05 |
| Key derivation | Master key handling and subkey labels beyond the draft labels in the security model | M07 |
| Mode of operation and padding | How data longer than one 16-byte block is processed, how the last block is padded, and any chaining or counter construction. A block transformation alone, applied block by block, is not a secure way to encrypt data and is not proposed here. | M06 |
| Authenticated encryption | Which standard AEAD wraps experimental output in Protected mode, nonce and tag handling | M07 |
| Container | The `.dcl` binary format, mode byte, metadata authentication, size limits, uniform failure outcome | M08 |
| Constant-time behaviour | Not required. Table-based substitution is not constant-time (accepted research non-goal). | n/a |
| Security level | No security level is defined or claimed | n/a |

Catalogue v1 itself is not final. Before the first release that writes containers, semantics may still be corrected in place ([DECISIONS.md](DECISIONS.md) ADR-007). After that, a behaviour change needs a new type code.

## 7. Profile encoding: DCLP v1

All multi-byte integers are big-endian. There are no optional fields and no padding. Each valid profile has exactly one encoding.

| Field | Size (bytes) | Rule |
| :--- | :--- | :--- |
| Magic | 4 | ASCII `DCLP` (`44 43 4C 50`) |
| Format version | 1 | `01` |
| Generator version | 2 | 0 to 65,535 |
| Seed length | 1 | `00` or `20` hexadecimal (0 or 32) |
| Seed | 0 or 32 | |
| Round count | 1 | 1 to 32 |
| Per round: transformation count | 1 | 1 to 8 |
| Per transformation: type | 1 | Any byte; an unknown code is a validation error |
| Per transformation: parameter length | 2 | 0 to 256 |
| Per transformation: parameters | n | |
| End of input | | Trailing bytes are rejected |

A decoder MUST reject input longer than 66,377 bytes before parsing, and MUST check each count and length against its limit before allocating. A decoder MUST validate the profile after parsing. A writer MUST validate before writing.

Two sizes must not be confused. The **maximum structurally decodable size** is 8 + 32 + 1 + 32 x (1 + 8 x (3 + 256)) = 66,377 bytes (every slot a 256-byte descriptor). The **maximum semantically valid size** under catalogue v1 is 66,121 bytes: a valid profile needs at least one `XorRoundKey`, which has no parameters and takes 3 bytes instead of 259, so 66,377 - 256 = 66,121. DCLP v1 accepts anything up to 66,377 bytes at the framing level; the validator then rejects profiles that break a rule.

Example (derived by hand from the layout, not produced by running code): the smallest manual profile has one round with one `XorRoundKey`:

```text
44 43 4C 50   magic "DCLP"
01            format version
00 00         generator version 0 (manual)
00            seed length 0
01            round count 1
01            transformations in round 0: 1
05            type XorRoundKey
00 00         parameter length 0
```

That is 13 bytes.

**Fingerprint:** lowercase hexadecimal SHA-256 of the canonical encoding, 64 characters. Equal profiles have equal fingerprints. The fingerprint identifies a profile; it is not secret and not an authentication tag.

Compatibility: a decoder reads every released format version up to its own and rejects newer ones. Type codes are append-only. Decoding does not depend on the generator version.

## 8. Invariants

Every valid profile MUST satisfy these. Items 1 to 3 are proof obligations from the per-type bijection arguments in section 5; tests sample them and do not prove them.

| Id | Invariant |
| :--- | :--- |
| I1 | For every transformation `t` and every 16-byte state `x`: `Inverse(Forward(x)) = x`. |
| I2 | For every transformation `t` and every state `x`: `Forward(Inverse(x)) = x`. |
| I3 | For a profile with transformations `t1, ..., tn` in order, `Forward = tn o ... o t1` and `Inverse = t1^-1 o ... o tn^-1` (inverses in reverse order). Hence `Inverse(Forward(x)) = x` for all 2^128 states, for any subkeys. |
| I4 | `Serialize(Deserialize(b)) = b` for every accepted byte string `b`, and `Deserialize(Serialize(p)) = p` for every valid profile `p`. |
| I5 | A profile contains no key material, and no operation on a profile reads or writes a key. |
| I6 | Validation is deterministic, bounded in time and memory by the input size, and returns every error in a fixed order. |
| I7 | A transformation is deterministic, allocates nothing per call, and leaves a 16-byte state as a 16-byte state. |

I3 depends only on bijectivity: it holds whether or not the transformations are cryptographically strong. Reversibility says nothing about security.

## 9. Validation rules (summary)

The validator (`ProfileValidator`, see [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md)) reports every violation, not only the first.

| Code | Rule |
| :--- | :--- |
| `UnsupportedGeneratorVersion` | Generator version is not 0 or 1 (reported first) |
| `InvalidSeedLength` | Seed length is 0 for generator version 0, otherwise 32 |
| `RoundCountOutOfRange` | Rounds are 1 to 32 |
| `TransformationCountOutOfRange` | Each round has 1 to 8 transformations |
| `UnknownTransformationType` | The type is one of codes 1 to 5 |
| `InvalidParameterLength` | Length equals the catalogue length |
| `NotAPermutation` | Substitution and permutation tables are bijections on their index sets |
| `RotationOutOfRange` | Each rotation amount is at most 31 |
| `MatrixNotInvertible` | The matrix is invertible over GF(2^8) |
| `IdentityTransformation` | The descriptor is not the identity |
| `MissingKeyMixing` | At least one `XorRoundKey` exists in the profile |

## 10. Open questions

| Question | Why it matters |
| :--- | :--- |
| Should the profile require both a nonlinear and a linear layer? | The externally supplied preliminary observations ([RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md) section 6) contrast a linear-only variant with variants that include nonlinear substitution. They are unkeyed, not reproduced by DCL and no proof of security. |
| Is 8 transformations per round and 32 rounds enough for planned experiments? | Limits are part of the format; changing them changes the format version ([ARCHITECTURE.md](ARCHITECTURE.md) section 13). |
| ~~Which limits are final: 1 to 8 per round or 1 to 16?~~ | Resolved by ADR-012: 1 to 8 transformations per round, 1 to 32 rounds, at most 66,377 encoded bytes (66,121 for a semantically valid profile). |
| Should DCLP be published as a standalone specification for readers outside .NET? | Listed in the architecture revisit triggers. |
