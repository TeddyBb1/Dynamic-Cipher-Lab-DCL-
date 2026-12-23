# DCL.Cryptography integration contract

Status: sections 1, 3.9, 5 and 6 updated for M08 (2026-12-23); the rest describes the profile API of M01 to M03, which is unchanged

Audience: Member 2 (ASP.NET MVC, EF Core, PostgreSQL), Member 3 (frontend), Member 4 (benchmarks, Docker).

This document lists what you may depend on from `DCL.Cryptography` today, and what does not exist yet. It describes the library only. It makes no assumption about your code, and the library does not depend on it.

> **Encryption is available through `DclContainer`** (section 3.9): standard AES-256-GCM or ChaCha20-Poly1305, by default without DCL-128. The protection comes only from these algorithms. A profile alone is not encrypted data. DCL-128 is an experimental, unaudited research construction with no security claim ([SECURITY_MODEL.md](SECURITY_MODEL.md)).

## 1. Summary

| Need | Available today | Deferred |
| :--- | :--- | :--- |
| Represent a cipher profile in code | Yes: `CipherProfile` and related types | |
| Check a profile against the rules | Yes: `ProfileValidator` | |
| Store or transmit a profile as bytes | Yes: `CipherProfileSerializer` (DCLP v1) | |
| Identify a profile | Yes: 64-character fingerprint | |
| Show the catalogue, limits and error codes in a UI | Yes: `TransformationType`, `TransformationCatalog`, `ProfileLimits`, error enums | |
| Register services in DI | Yes: `AddDclCryptography()` | Configuration options |
| Run transformations on a 16-byte block | Yes, experimental (M02) | |
| Generate a profile from a seed | Yes, experimental (M03) | |
| Encrypt or decrypt data up to 64 MiB, `.dcl` container | Yes: `DclContainer` (M08) | Streams and larger files |
| Key derivation, AEAD (AES-256-GCM, ChaCha20-Poly1305) | Yes, inside `DclContainer` (M07) | Passwords |
| Analysis metrics (avalanche, entropy, S-box quality) | No | M09 |
| Cipher throughput to benchmark | No | M10 |

Milestones are defined in [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md).

## 2. How to reference the library

| Item | Value | Source |
| :--- | :--- | :--- |
| Project | `src/DCL.Cryptography/DCL.Cryptography.csproj` | file in repository |
| Target framework | `net10.0` | csproj |
| Distribution | Project reference only; no NuGet package | [DECISIONS.md](DECISIONS.md) ADR-001 |
| Package dependency | `Microsoft.Extensions.DependencyInjection.Abstractions` 10.0.16 | csproj |
| Library depends on other DCL projects | No | ADR-001; enforced by `DependencyRuleTests` |

Direction of dependencies: your projects reference `DCL.Cryptography`; it never references yours. Keep any code that touches EF Core, HTTP or storage on your side of the boundary. Adapters that connect the two belong to the infrastructure layer ([ARCHITECTURE.md](ARCHITECTURE.md) section 3).

```mermaid
flowchart LR
    Web[Member 2 / 3: web layer] --> App[Application layer]
    Infra[Infrastructure adapters] --> App
    Infra --> Crypto[DCL.Cryptography]
    Bench[Member 4: benchmarks] -.-> Crypto
    Crypto -. "reference forbidden" .-> Web
    classDef mint fill:#103c3b,stroke:#64f5d5,color:#e7fff8
    class Crypto mint
```

The dotted edge labelled "reference forbidden" marks a dependency that must never exist.

## 3. Public API available today

All types below are `public` in the library. Namespaces are the ones in the source.

### 3.1 Domain: `DCL.Cryptography.Domain`

| Type | Purpose |
| :--- | :--- |
| `CipherProfile` | Sealed, immutable. `GeneratorVersion` (`ushort`), `Seed` (`ImmutableArray<byte>`), `Rounds` (`ImmutableArray<RoundDefinition>`), `TransformationCount`, `IsManual`. Value equality; `ToString()` never prints the seed. Constructor: `CipherProfile(ushort generatorVersion, ReadOnlySpan<byte> seed, params ReadOnlySpan<RoundDefinition> rounds)`. |
| `RoundDefinition` | Sealed, immutable. `Transformations` (`ImmutableArray<TransformationDescriptor>`). Constructor takes `params ReadOnlySpan<TransformationDescriptor>`. |
| `TransformationDescriptor` | Sealed, immutable. `Type` and `Parameters` (`ImmutableArray<byte>`). Constructor: `TransformationDescriptor(TransformationType type, ReadOnlySpan<byte> parameters)`. |
| `TransformationType` | `byte` enum: `Unspecified = 0`, `SubstituteBytes = 1`, `PermuteBytes = 2`, `RotateWords32 = 3`, `MixColumnsGf256 = 4`, `XorRoundKey = 5`. Codes are append-only. |
| `TransformationCatalog` | Static. `IsKnown(TransformationType)`; `GetParameterLength(TransformationType)` returns 256, 16, 4, 16 or 0 (throws `ArgumentOutOfRangeException` for an unknown type). |
| `ProfileLimits` | Static constants, see section 5. |

Constructors copy their inputs and do not validate rules. A profile built in memory can be invalid; only `ProfileValidator`, `Serialize` and `Deserialize` check it.

### 3.2 Validation: `DCL.Cryptography.Validation`

| Type | Purpose |
| :--- | :--- |
| `ProfileValidator` | Sealed, stateless, thread-safe. `Validate(CipherProfile)` returns `ProfileValidationResult`; it does not throw for an invalid profile. It checks correctness and bounds only, not cryptographic quality. |
| `ProfileValidationResult` | `IsValid`, `Errors` (`ImmutableArray<ProfileValidationError>`, fixed order), `ThrowIfInvalid()`. |
| `ProfileValidationError` | Record: `Code`, `Path`, `Message`. Paths are 0-based, for example `rounds[0].transformations[1].parameters`. Messages never contain seed or parameter bytes. |
| `ProfileValidationErrorCode` | `RoundCountOutOfRange` 1, `TransformationCountOutOfRange` 2, `UnknownTransformationType` 3, `InvalidParameterLength` 4, `NotAPermutation` 5, `IdentityTransformation` 6, `RotationOutOfRange` 7, `MatrixNotInvertible` 8, `MissingKeyMixing` 9, `InvalidSeedLength` 10, `UnsupportedGeneratorVersion` 11. Values are append-only. |
| `InvalidProfileException` | Carries `ValidationResult`. |

### 3.3 Serialization: `DCL.Cryptography.Serialization`

| Type | Purpose |
| :--- | :--- |
| `CipherProfileSerializer` | Sealed, stateless, thread-safe. Constructor takes a `ProfileValidator`. `byte[] Serialize(CipherProfile)`, `CipherProfile Deserialize(ReadOnlySpan<byte>)`, `string ComputeFingerprint(CipherProfile)`. Both directions validate. |
| `CanonicalProfileFormat` | Constants: `CurrentVersion = 1`, `FixedHeaderBytes = 8`, `MaxEncodedBytes = 66377`, `Magic` (`DCLP`). |
| `ProfileFormatException` | `Error` (`ProfileFormatError`) and `Offset` (`int`). |
| `ProfileFormatError` | `InputTooLarge` 1, `Truncated` 2, `InvalidMagic` 3, `UnsupportedFormatVersion` 4, `InvalidSeedLength` 5, `RoundCountOutOfRange` 6, `TransformationCountOutOfRange` 7, `ParameterLengthOutOfRange` 8, `TrailingData` 9. Values are append-only. |

The byte layout is in [DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md) section 7.

### 3.4 Contract and exceptions

| Type | Namespace | Purpose |
| :--- | :--- | :--- |
| `IReversibleTransformation` | `DCL.Cryptography.Abstractions` | `void Forward(Span<byte> state)` and `void Inverse(Span<byte> state)`; in place, exactly 16 bytes, otherwise `ArgumentException`. The library has no implementation yet. |
| `DclCryptographyException` | `DCL.Cryptography` | Abstract base of `ProfileFormatException` and `InvalidProfileException`. |

`Gf256` (field arithmetic) is `internal` and is not part of the contract.

### 3.5 Dependency injection

`AddDclCryptography()` is an extension on `IServiceCollection`. It lives in the namespace `Microsoft.Extensions.DependencyInjection`, so no extra `using` is needed beyond the standard one.

```csharp
services.AddDclCryptography();
```

It registers `ProfileValidator` and `CipherProfileSerializer` as singletons with `TryAddSingleton`. Calling it twice is harmless. It takes no options. It throws `ArgumentNullException` for a null collection. There are no interfaces to inject: request the concrete classes.

### 3.7 Transformations: `DCL.Cryptography.Transformations` (M02, experimental)

| Type | Purpose |
| :--- | :--- |
| `SubstituteBytesTransformation(ReadOnlySpan<byte> table)` | Catalogue code 1 |
| `PermuteBytesTransformation(ReadOnlySpan<byte> permutation)` | Code 2, `out[i] = in[p[i]]` |
| `RotateWords32Transformation(ReadOnlySpan<byte> amounts)` | Code 3 |
| `MixColumnsGf256Transformation(ReadOnlySpan<byte> matrix)` | Code 4 |
| `XorRoundKeyTransformation(ReadOnlySpan<byte> subkey)` | Code 5; `IDisposable`, zeroes its private subkey copy |
| `ExperimentalTransformationPipeline.Create(CipherProfile, ReadOnlySpan<byte> subkeys)` | Composes a validated profile; `IDisposable`; Forward in profile order, Inverse reversed |

Invalid constructor input throws `ArgumentException`; a wrong state length throws `ArgumentException` before any byte changes; use after `Dispose` throws `ObjectDisposedException`. Subkeys are supplied by the caller (synthetic in M02); there is no key schedule, mode, padding or file encryption. Do not present this as encryption.

### 3.8 Generator: `DCL.Cryptography.Generation` (M03, experimental)

| Member | Purpose |
| :--- | :--- |
| `CipherProfileGenerator.Generate(ReadOnlySpan<byte> seed)` | Deterministic profile (version 1) from a public 32-byte seed; 2,505 bytes when serialized |
| `CipherProfileGenerator.GenerateFresh()` | Same, with a fresh random seed; the profile carries the seed |
| `CipherProfileGenerator.MatchesGeneratedProfile(CipherProfile)` | Explicit provenance comparison; never required for decoding |
| `CipherProfileGeneratorV2` / `CipherProfileGeneratorV3` / `CipherProfileGeneratorV4` (`Generate`, `GenerateFresh`, `MatchesGeneratedProfile`) | Experimental versions 2 (affine AES S-boxes), 3 (V2 plus Cauchy MDS mixing matrices) and 4 (V3 with column-complete byte permutations and byte-aligned rotations, proved layer branch number 5); same 2,505-byte format. Supported generator versions are `[0, 1, 2, 3, 4]` |
| `ProfileGenerationException` (`Failure`) | A fixed bound was exhausted |

**Provenance:** a generator-version label (1, 2, 3 or 4) inside a decoded profile is not proof of origin or quality; the validator checks structure only (for example it accepts any invertible mixing matrix under a version 3 label). Call the matching version's `MatchesGeneratedProfile` before relying on any property of a profile (for V3: Cauchy/MDS matrices). The seed and the profile are public; do not treat either as a secret or derive keys from them. Record the seed to reproduce a profile; do not assume distinct seeds give distinct effective transformations. Eight subkeys of 16 bytes must still be supplied separately to build a pipeline.

### 3.9 Encryption: `DCL.Cryptography.Encryption.DclContainer` (M08)

| Member | Use |
| :--- | :--- |
| `byte[] Encrypt(masterKey, plaintext, options = null, cancellationToken)` | Creates a container. The master key has exactly 32 random bytes; it is not a password. Default: standard AES-256-GCM |
| `byte[] Decrypt(masterKey, container, policy = null, cancellationToken)` | Returns the plaintext only after authentication |
| `bool VerifyAuthentication(masterKey, container, policy = null)` | Checks the tag; returns no plaintext |
| `ContainerInfo ReadHeader(header, totalLength)` | Public fields without a key. **Not authenticated**: never base a decision on them |

Exceptions: `ContainerFormatException` (`Reason` names a public field; not a valid container), `DecryptionFailedException` (wrong key or modified data; do not try to tell them apart), `PlatformNotSupportedException` (algorithm missing; there is no fallback), `ArgumentException` for a key or plaintext of the wrong size. The caller stores the key, chooses file names and clears its own copies of key and plaintext. Format: DCL_CONTAINER_SPECIFICATION.md. Since M10, `Decrypt` in mode 2 runs the experimental layer on up to 8 thread-pool threads for payloads of 256 KiB or more (same bytes as one thread; only after authentication); encryption stays on the calling thread.

## 4. Behaviour you can rely on

| Behaviour | Detail |
| :--- | :--- |
| Thread safety | Domain types are immutable; validator and serializer are stateless. |
| No I/O | The library reads no configuration, files, network, clock or random source and does not log. |
| Exception types | Misuse: `ArgumentNullException` or `ArgumentException`. Malformed bytes: `ProfileFormatException`. Rule violations at `Serialize` or `Deserialize`: `InvalidProfileException`. Both domain exceptions derive from `DclCryptographyException`; catch that at your boundary. |
| Decode guarantee | `Deserialize` throws only these exception types for any input ([DECISIONS.md](DECISIONS.md) ADR-009). Tests exercise malformed input (`MalformedInputTests`). |
| Safe messages | Exception messages hold codes, paths and offsets only. You may log them. Do not log profile bytes together with any key material from your own code. |
| Round trip | `Serialize(Deserialize(b))` equals `b` for every accepted `b`. |
| Fingerprint | Lowercase hexadecimal SHA-256 of the canonical encoding, 64 characters. Equal profiles have equal fingerprints. It identifies a profile; it is not a secret and not an integrity tag. |
| Profile is public | A profile holds no key material and may be stored in clear. Never put a key into a seed or parameter field. |
| Encoding is frozen | DCLP v1 is frozen by golden vectors in the tests. Type codes are append-only. A reader rejects newer format versions and unknown type codes. |

## 5. Limits

| Limit | Value | Source in code |
| :--- | :--- | :--- |
| Block and state size | 16 bytes | `ProfileLimits.BlockSizeBytes` |
| Rounds per profile | 1 to 32 | `MinRounds`, `MaxRounds` |
| Transformations per round | 1 to 8 | `MinTransformationsPerRound`, `MaxTransformationsPerRound` |
| Parameter bytes per descriptor | at most 256 (exact length per type) | `MaxParameterBytes` |
| Seed | 0 bytes if `GeneratorVersion` is 0, otherwise exactly 32 | `SeedSizeBytes`, `ManualGeneratorVersion` |
| Key-mixing | at least one `XorRoundKey` per profile | `ProfileValidator` |
| Encoded profile | at most 66,377 bytes | `CanonicalProfileFormat.MaxEncodedBytes` |

The limits in this table are the only ones in force (ADR-012); the earlier 16-transformations-per-round and 8 KiB drafts are superseded. The decoder accepts at most 66,377 bytes (maximum structurally decodable size); a semantically valid profile under catalogue v1 is at most 66,121 bytes (it needs at least one `XorRoundKey`, 3 bytes instead of 259). Size any database column, form field or container block for 66,377 bytes.

Other limits in SECURITY_MODEL.md (plaintext cap of 64 MiB, header and container sizes, nonce, salt, tag and instance id lengths) belong to the container; the values in force are in DCL_CONTAINER_SPECIFICATION.md section 7 and are enforced by `DclContainer`.

## 6. What each team member may depend on

### Member 2: ASP.NET MVC, EF Core, PostgreSQL

You may:

- Reference the project and call `AddDclCryptography()`.
- Persist a profile as the `byte[]` from `Serialize` and its fingerprint string. A fixed-length text column of 64 characters fits the fingerprint.
- Re-validate stored bytes by calling `Deserialize` when loading.
- Catch `DclCryptographyException` (and its two subtypes) at the infrastructure boundary and map it to your own error model.

Consuming the library from EF Core or JSON code:

- `CipherProfile` has a single span-based constructor, so reflection-based materializers (EF Core entity mapping, System.Text.Json) cannot build it. Map it with a value converter around `Serialize` / `Deserialize`, or store the canonical bytes directly.
- `GetHashCode` is randomized per process; never persist it. The 64-character fingerprint is the stable identity.
- `ProfileValidationError.Path` (for example `rounds[2].transformations[0].parameters`) is a stable contract suitable for field-level error display.

You must not:

- Label anything except the output of `DclContainer.Encrypt` as encrypted (a serialized profile is not).
- Store the master key next to the containers, in the same table or in logs.
- Attribute the protection to DCL-128 in names or UI.
- Make `DCL.Cryptography` reference EF Core, ASP.NET or any DCL project.

The library has no service interface for encryption ([ARCHITECTURE.md](ARCHITECTURE.md) section 12). Define your own application-layer contract and call `DclContainer` behind it.

### Member 3: frontend

You may display, from the web layer:

- The catalogue: the five type names, their parameter lengths and semantics ([DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md) section 5).
- Profile structure: generator version, rounds, transformations. A JSON view of a profile is built by the web layer; it is a view only and must never be used as profile identity (ADR-006).
- The fingerprint, validation error codes and paths, and the limits.

You must not:

- Describe the experimental layer as the source of the protection, or show `ReadHeader` data as verified.
- Show benchmark or avalanche figures. The library produces none. The preliminary figures in [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md) section 6 are externally supplied and unreproduced; do not show them as results.
- Show a security claim for DCL-128 or a comparison that favours it over AES or ChaCha20.

### Member 4: benchmarks and Docker

You may:

- Build and run the test project (section 7) in a container with the .NET 10 SDK.
- Benchmark the standard primitives (AES-256-GCM, and ChaCha20-Poly1305 where `ChaCha20Poly1305.IsSupported`) directly through the .NET base library, independently of this library, to build the harness.
- Time `Serialize`, `Deserialize`, `Validate` and `ComputeFingerprint`. These are profile operations, not cipher throughput; label them so.

You must not:

- Report DCL-128 throughput as an advantage. Measured values are in M07_PERFORMANCE_RESULTS.md, M08_REPORT.md and M10_OPTIMIZATION_RESULTS.md; the reporting rules are in [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md) sections 4 and 5.
- Put secrets, keys or real data in test images or compose files.

## 7. Build and test

No solution file exists at the repository root, so address the projects directly. The test project is an xunit v3 executable using Microsoft.Testing.Platform on the .NET 10 SDK; its `global.json` (inside `tests/DCL.Cryptography.Tests`) opts into the new `dotnet test` experience, so run the tests from that folder. These commands were run for M01 and finished with 0 warnings and all tests passing:

```text
dotnet build src/DCL.Cryptography/DCL.Cryptography.csproj -c Release
cd tests/DCL.Cryptography.Tests
dotnet test -c Release
```

From the repository root, `dotnet test` does not work with this layout (the Microsoft.Testing.Platform opt-in lives in the test folder's `global.json`, so the root invocation falls back to VSTest and fails with `MSB1001: Unknown switch --project`). Two supported root-level alternatives exist: `dotnet run --project tests/DCL.Cryptography.Tests -c Release`, or the script `scripts/test-crypto.ps1`, which restores, builds in Release and runs the tests from the test folder.

What the tests cover (test files under `tests/DCL.Cryptography.Tests`): domain model, catalogue, GF(2^8) arithmetic, validator, serializer with golden vectors, malformed input, the reversibility harness (checked against test doubles), DI registration, and the dependency rule (the library references only `System.*` and the DI abstractions), the transformations, the pipeline, the generator (reference vectors, byte stream, sampler, rejection paths, diversity study) and the architecture rules. Experiment data export: `DCL_M03_EXPORT_DIR=<dir> dotnet test -c Release --filter-class "*DiversityStudyTests"`.

## 8. Deferred: what will change the contract

| Milestone | Addition | Effect on you |
| :--- | :--- | :--- |
| M02 | Transformation implementations (delivered) | Library gains types that implement `IReversibleTransformation` |
| M03 | Profile generator (delivered) | Profiles can be produced from a 32-byte seed; version 0 stays reserved for manual profiles |
| M06 | Layer-aware generator V4, multi-round bounds, key schedule research (research milestone; delivered as research, no engine API) | The data-processing engine formerly planned as M06 moves to a later milestone; no new public data-processing API in M06 |
| M07 | Key management and AEAD (delivered) | Protected mode; key handling rules in [SECURITY_MODEL.md](SECURITY_MODEL.md) section 4 apply to your code that supplies keys |
| M08 | `.dcl` container (delivered) | Stored format, size limits and a single decryption-failure outcome |
| M09 to M10 | Analysis and performance results (delivered: M09_EXPERIMENTAL_RESULTS.md, M10_OPTIMIZATION_RESULTS.md) | Figures that may be shown, with their reproducibility records. No API change; mode 2 decryption of 256 KiB or more uses up to 8 thread-pool threads (M10) |
| M11 | Integration | Adapters between this library and the application |

Interface names planned in ARCHITECTURE.md section 12 (`IProfileGenerator`, `IExperimentalCipherEngine`, `IAuthenticatedEncryptionService`) are not part of the contract until they exist in the source. When the public API changes, this document is updated in the same change.

## 9. Open items

| Item | Detail |
| :--- | :--- |
| Container header budget | The container (M08) must carry a profile block of up to 66,377 bytes; SECURITY_MODEL.md section 6 budgets it separately from the fixed header. Settle exact layout in M08. |
| Milestone labels | ARCHITECTURE.md and DECISIONS.md use an earlier milestone numbering. See the note at the top of [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md). |
