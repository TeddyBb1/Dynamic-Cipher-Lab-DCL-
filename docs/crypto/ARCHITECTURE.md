# DCL-128 cryptographic engine: architecture (M01)

Status: accepted for M01 (Foundation and Architecture) · Date: 2026-12-17
Decisions and their reasons are in [DECISIONS.md](DECISIONS.md). Security boundaries, key handling and container authentication are in [SECURITY_MODEL.md](SECURITY_MODEL.md). If that document sets a stricter limit than this one, the stricter limit applies.

> DCL-128 is an experimental, academic cipher family. Nothing in this document claims security, novelty or superiority over AES or ChaCha20.

## 1. Scope of M01

M01 delivers the foundation that every later milestone builds on. It contains **no cipher**:

| In M01 | Not in M01 (milestone that adds it) |
| :--- | :--- |
| Cipher profile domain model (immutable, value equality) | Transformation implementations (M02, delivered) |
| Transformation catalogue v1: type codes, parameter shapes, normative semantics | Profile generator from a seed (M03, delivered; see 6b) |
| Profile validator with an aggregate result | Pipeline / experimental engine (experimental composition in M02; full engine later) |
| Canonical binary profile encoding (DCLP v1) and fingerprint | Key derivation and subkeys (M06/M07, per SECURITY_MODEL.md) |
| `IReversibleTransformation` contract | Standard AEAD wrapper, Protected mode (M07) |
| Reversibility test harness (test project) | `.dcl` container format (M08) |
| DI registration extension | Analysis metrics such as avalanche, entropy, S-box quality (Analysis Lab) |

## 2. Requirements and assumptions

| Id | Kind | Requirement |
| :--- | :--- | :--- |
| R1 | F | A profile describes a 128-bit block transformation as an ordered list of rounds, each an ordered list of transformations with parameters. |
| R2 | F | Every valid profile defines a bijection on the 16-byte state; decryption applies the inverses in reverse order. |
| R3 | F | Malformed or out-of-bounds profiles are rejected with a precise, machine-readable reason. |
| R4 | F | A profile has exactly one byte encoding, so it can be stored, authenticated, fingerprinted and compared. |
| R5 | F | Profiles are reproducible: the same generator version and seed yield the same profile (enforced from M03, when the generator exists). |
| R6 | N | The library is independent of MVC, HTTP, EF Core, Docker and UI, and is usable from .NET dependency injection. |
| R7 | N | Every parse and validation runs in bounded time and memory, whatever the input. |
| R8 | N | Minimal dependencies; `net10.0`, nullable enabled, xUnit tests. |
| R9 | N | Old encoded profiles stay readable after the library evolves, or are rejected explicitly, never misinterpreted. |

Assumptions: one process, in-memory use; a profile is small (at most 66,377 encoded bytes, typically under 2 KB); profiles are public data (they contain no key material); throughput targets belong to the engine milestones, not to M01.

## 3. Placement in the solution

The engine is a separate class library. Application code reaches it through the adapters that the infrastructure layer owns; the library itself references no DCL project.

```mermaid
flowchart LR
    Web[DCL.Web] --> App[DCL.Application]
    Infra[DCL.Infrastructure] --> App
    Infra --> Crypto[DCL.Cryptography]
    Tests[DCL.Cryptography.Tests] --> Crypto
    Crypto --> BCL[(.NET base library)]
    Crypto --> DIA[(Microsoft.Extensions.DependencyInjection.Abstractions)]
    classDef mint fill:#103c3b,stroke:#64f5d5,color:#e7fff8
    class Crypto,Tests mint
```

The README's planned layout places cryptography inside `DCL.Infrastructure`. ADR-001 changes this: the engine is its own project so that it can be built, tested and reasoned about without the web stack.

## 4. Components and dependency direction

```mermaid
flowchart TB
    subgraph M01[M01: implemented]
        DOM[Domain<br/>CipherProfile, RoundDefinition,<br/>TransformationDescriptor, catalogue, limits]
        MATH[Mathematics<br/>GF 2^8 arithmetic, internal]
        VAL[Validation<br/>ProfileValidator, result, errors]
        SER[Serialization<br/>CipherProfileSerializer, DCLP v1]
        ABS[Abstractions<br/>IReversibleTransformation]
        DI[DependencyInjection<br/>AddDclCryptography]
    end
    subgraph Later[Later milestones: target state]
        GEN[Generation]
        TRF[Transformations]
        EXP[Experimental pipeline]
        SEC[Security: KDF, AEAD]
    end
    VAL --> DOM
    VAL --> MATH
    SER --> DOM
    SER --> VAL
    DI --> VAL
    DI --> SER
    GEN -.-> DOM
    GEN -.-> VAL
    TRF -.-> ABS
    TRF -.-> DOM
    TRF -.-> MATH
    EXP -.-> TRF
    EXP -.-> VAL
    SEC -.-> EXP
```

| Component | Single responsibility | Owns |
| :--- | :--- | :--- |
| Domain | Represent a profile as immutable data; define the catalogue and limits | Profile structure, type codes, numeric limits |
| Mathematics | GF(2^8) multiplication, inversion, 4×4 matrix inversion | Field definition (polynomial 0x11B) |
| Validation | Decide whether a profile satisfies every correctness and bound rule | The rule set and error codes |
| Serialization | Convert between a valid profile and its canonical bytes; fingerprint | The DCLP byte layout |
| Abstractions | The block transformation contract | `IReversibleTransformation` semantics |
| DependencyInjection | Register the stateless services | Registration only |

Rules: dependencies point downward only; Domain and Abstractions depend on nothing; no component reads configuration, files, the network, the clock or a random source. All M01 types are immutable or stateless and therefore thread-safe.

## 5. Domain model

```mermaid
classDiagram
    class CipherProfile {
        +ushort GeneratorVersion
        +ImmutableArray~byte~ Seed
        +ImmutableArray~RoundDefinition~ Rounds
        +int TransformationCount
        +bool IsManual
    }
    class RoundDefinition {
        +ImmutableArray~TransformationDescriptor~ Transformations
    }
    class TransformationDescriptor {
        +TransformationType Type
        +ImmutableArray~byte~ Parameters
    }
    class TransformationType {
        <<enumeration>>
        Unspecified = 0
        SubstituteBytes = 1
        PermuteBytes = 2
        RotateWords32 = 3
        MixColumnsGf256 = 4
        XorRoundKey = 5
    }
    class ProfileValidationResult {
        +bool IsValid
        +ImmutableArray~ProfileValidationError~ Errors
    }
    class IReversibleTransformation {
        <<interface>>
        +Forward(Span~byte~ state)
        +Inverse(Span~byte~ state)
    }
    CipherProfile "1" *-- "1..32" RoundDefinition
    RoundDefinition "1" *-- "1..8" TransformationDescriptor
    TransformationDescriptor --> TransformationType
```

The profile's function is the composition of all transformations in order: `rounds[0].transformations[0]` first, the last transformation of the last round last. Rounds group transformations for analysis (per-round measurements, configurable round counts); they add no semantics of their own.

A profile is explicit data. `GeneratorVersion` and `Seed` record provenance: `GeneratorVersion = 0` marks a manually built profile (no seed); `GeneratorVersion = 1` names the generator algorithm that produced it from a 32-byte seed (the validator accepts only the versions in `ProfileLimits.SupportedGeneratorVersions`, currently 0, 1, 2, 3 and 4 (see ADR-030 and ADR-034); any other value fails with `UnsupportedGeneratorVersion`). Decoding and validation never need the generator (ADR-003).

## 6. Transformation catalogue v1

State: 16 bytes `s[0..15]`. Column `c` (and 32-bit word `c`) is bytes `s[4c..4c+3]`; words are read little-endian. GF(2^8) uses the polynomial x^8 + x^4 + x^3 + x + 1 (0x11B, as in FIPS-197).

| Code | Type | Parameter bytes | Validity rule | Forward | Inverse | Why it is a bijection |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | SubstituteBytes | 256 | Permutation of 0..255, not the identity | `s[i] = P[s[i]]` | `s[i] = P⁻¹[s[i]]` | Bytewise application of a byte permutation |
| 2 | PermuteBytes | 16 | Permutation of 0..15, not the identity | `out[i] = in[p[i]]` | `out[p[i]] = in[i]` | Reordering of positions |
| 3 | RotateWords32 | 4 | Each value 0..31, not all zero | word `w` rotated left by `r[w]` | rotated right by `r[w]` | Rotation is a permutation of bit positions |
| 4 | MixColumnsGf256 | 16 | Row-major 4×4 matrix over GF(2^8), invertible, not the identity | each column `x ← M·x` | `x ← M⁻¹·x` | Invertible linear map on each column |
| 5 | XorRoundKey | 0 | None | `s ^= K[k]` | `s ^= K[k]` | XOR with a constant is self-inverse |

`K[k]` is the k-th 16-byte subkey, where `k` is the 0-based position of this descriptor among all `XorRoundKey` descriptors in profile order. Subkeys are derived from the user key in a later milestone (M06/M07), as SECURITY_MODEL.md specifies; they are never part of a profile.

A composition of bijections is a bijection, so every valid profile satisfies `Inverse(Forward(x)) = x` for all 2^128 states (R2). Tests check this on samples; the argument in the table is the proof obligation.

**Validation checks correctness and bounds, not quality.** Whether an S-box has good differential uniformity, whether a matrix is MDS, or whether diffusion is sufficient are research measurements for the Analysis Lab, not reasons for rejection (ADR-004). The catalogue includes both nonlinear substitution and linear mixing, so later analysis can compare configurations with and without the nonlinear layer, including attempts to reproduce externally supplied preliminary observations. DCL has not reproduced those observations and makes no claim based on them.

Type codes are append-only: a code is never reused or renumbered, and once a release writes containers, the semantics of an existing code never change. A different behaviour gets a new code (ADR-007).

## 6a. Transformation implementations (M02)

The namespace `DCL.Cryptography.Transformations` holds the five implementations of `IReversibleTransformation` and the experimental pipeline. It depends on Domain, Validation (the rule functions), Mathematics (`Gf256`) and Abstractions; none of these depends on it (enforced by `DependencyRuleTests` A5). The pipeline lives in the same namespace as the steps it composes; it is experimental and may move. Details: [TRANSFORMATION_CATALOGUE.md](TRANSFORMATION_CATALOGUE.md). The component diagram in section 4 predates M02 and shows these as later milestones; the paragraph above is authoritative.

## 6b. Profile generator V1 (M03)

`DCL.Cryptography.Generation` holds the deterministic generator (`CipherProfileGenerator`, internal `HmacSha256ByteStream`, `BoundedSampler`). It depends on Domain, Validation (rule functions) and Mathematics, never on Serialization or Transformations, and nothing below it depends on it (`DependencyRuleTests` A5, A7, A8). It produces explicit profiles; decoding and validation never run it (ADR-003). Specification: [GENERATOR_V1_SPECIFICATION.md](GENERATOR_V1_SPECIFICATION.md). The generator is a static pure function and is not registered in DI.

## 7. Limits

| Limit | Value | Enforced by |
| :--- | :--- | :--- |
| Block / state size | 16 bytes | Contract, transformations |
| Rounds per profile | 1..32 | Decoder, validator |
| Transformations per round | 1..8 | Decoder, validator |
| Parameter bytes per descriptor | ≤ 256 (exact length per type) | Decoder (cap), validator (exact) |
| Seed | 0 bytes if `GeneratorVersion = 0`, otherwise exactly 32 | Decoder (0 or 32), validator (consistency) |
| Generator version | 0 to 4 (`SupportedGeneratorVersions`, ADR-034); decoder reads any ushort | Validator |
| Key-mixing steps | ≥ 1 `XorRoundKey` per profile (≤ 256 by construction) | Validator |
| Encoded profile | ≤ 66,377 bytes (maximum structurally decodable); ≤ 66,121 bytes for a semantically valid profile (it needs one 3-byte `XorRoundKey`, replacing a 259-byte descriptor) | Decoder, checked before parsing |

## 8. Canonical encoding: DCLP v1

All multi-byte integers are big-endian. There are no optional fields and no padding, so each profile has exactly one encoding.

| Field | Size | Rule |
| :--- | :--- | :--- |
| Magic | 4 | ASCII `DCLP` (`44 43 4C 50`) |
| Format version | 1 | `01` |
| Generator version | 2 | `0..65535` |
| Seed length | 1 | `0` or `32` |
| Seed | 0 / 32 | |
| Round count | 1 | `1..32` |
| Per round: transformation count | 1 | `1..8` |
| Per transformation: type | 1 | Any byte (an unknown code is a validation error) |
| Per transformation: parameter length | 2 | `0..256` |
| Per transformation: parameters | n | |
| End of input | | Trailing bytes are rejected |

Fingerprint: lowercase hexadecimal SHA-256 of the canonical encoding (64 characters). Equal profiles have equal fingerprints.

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as CipherProfileSerializer
    participant V as ProfileValidator
    C->>S: Deserialize(bytes)
    S->>S: length ≤ 66,377? magic? version = 1?
    S->>S: parse counts and lengths against limits before each allocation
    alt structural error
        S-->>C: ProfileFormatException(code, offset)
    end
    S->>V: Validate(profile)
    alt any rule fails
        S-->>C: InvalidProfileException(result)
    else valid
        S-->>C: CipherProfile
    end
```

`Serialize` validates first, so the library never writes bytes it would refuse to read.

## 9. Error policy

| Situation | Outcome |
| :--- | :--- |
| Programming error (null argument, wrong span length) | `ArgumentNullException` / `ArgumentException` |
| Validating a profile | `ProfileValidationResult` with all errors in a fixed order; nothing is thrown |
| Malformed bytes | `ProfileFormatException` with a `ProfileFormatError` code and byte offset |
| Bytes or profile that break a rule at a boundary (`Serialize`, `Deserialize`, later pipeline construction) | `InvalidProfileException` carrying the result |

Both domain exceptions derive from `DclCryptographyException`. Messages contain codes, paths and offsets only: never parameter bytes, seeds, keys or plaintext. The library does not log; callers log the codes. When the container is built (M08), it maps every one of these failures to a single decryption-failure outcome (SECURITY_MODEL.md).

## 10. Versioning and compatibility

| Version | Meaning | Rule |
| :--- | :--- | :--- |
| Format version (byte) | DCLP byte layout | Bumped only when the layout changes. A decoder reads every released version up to its own and rejects newer ones (`UnsupportedFormatVersion`). Writers always write the newest. |
| Transformation type code | Behaviour of one transformation | Append-only. An unknown code is rejected and never skipped. |
| Generator version (ushort) | Generator algorithm used for provenance | For a given seed, a released generator version's output is frozen (golden tests from M03). Decoding does not depend on it. |

## 11. Failure walkthroughs

| Scenario | Behaviour | Recovery |
| :--- | :--- | :--- |
| Truncated or bit-flipped profile bytes | `ProfileFormatException` or `InvalidProfileException`; no partial object exists | The caller reports a decode failure; in Protected mode the AEAD tag check fails first. |
| Hostile input declaring 255 rounds or 65,535 parameter bytes | Rejected by the length cap or the count/length check before allocation; work is bounded by input size | None needed |
| Generator bug emits a non-invertible matrix or a duplicate S-box entry | The generator validates its output and fails; even a skipped check is caught by `Serialize` | Fix the generator; no undecryptable data is written. |
| A newer library adds type code 6; an older library reads such a profile | `UnknownTransformationType`, fail closed | Upgrade the reader |
| Format v2 is introduced | v1 readers reject it explicitly; v2 readers still read v1 | None needed |

## 12. Interfaces: kept, dropped, deferred

| Candidate | Decision | Reason |
| :--- | :--- | :--- |
| `IReversibleTransformation` | Kept (M01) | Five implementations delivered in M02; it is the Strategy seam the pipeline and the test harness target. |
| `IProfileValidator` | Dropped | One pure, deterministic implementation; tests use the real one. |
| `ICipherProfileSerializer` | Dropped | One canonical format; versions are handled inside it. |
| `CipherProfileVersion` | Dropped | Replaced by `ushort GeneratorVersion` plus the format version constant. |
| `CipherConfiguration` | Deferred to M03 as generator options | Only the generator needs it. |
| `IProfileGenerator` | Deferred to M03 | Becomes justified when more than one generator version must coexist. |
| `IExperimentalCipherEngine` | Deferred (M02 adds only an experimental composition class) | Decide once the pipeline and its consumer (benchmarks) exist. |
| `IAuthenticatedEncryptionService` | Deferred to M07 | Justified by two implementations (AES-256-GCM, ChaCha20-Poly1305). |

## 13. Architecture review (M01)

| Id | Severity | Finding | Resolution |
| :--- | :--- | :--- | :--- |
| AR-1 | major | The README describes reconstruction from seed parameters; ADR-003 embeds the explicit profile. | M08: the container stores the seed and the generator version, as the README describes (ADR-039); ADR-003 stays valid for the DCLP encoding of a profile outside the container. |
| AR-2 | minor | The README places cryptography in `DCL.Infrastructure`. | ADR-001: separate project; Infrastructure only hosts adapters. |
| AR-3 | minor | `IReversibleTransformation` has no production implementation in M01. | Accepted: the contract precedes M02; the harness is self-tested with test doubles. |
| AR-4 | minor | Table-based substitution is not constant-time. | Accepted non-goal for a research prototype; recorded in SECURITY_MODEL.md. |
| AR-5 | minor | Manual profiles (`GeneratorVersion = 0`) allow deliberately weak configurations. | Accepted: needed for ablation experiments; the application may restrict them. |

Revisit this architecture if any of these happens: the profile must carry key-dependent material; the format must be read outside .NET (publish DCLP as a standalone specification); a second profile encoding is required; or the limits in section 7 block a planned experiment.
