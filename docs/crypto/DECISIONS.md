# DCL-128 cryptographic engine: decision log

All decisions below are **Accepted** for M01 on 2026-12-17. A later decision that replaces one is added as a new entry and marks the old one "Superseded by ADR-NNN". See [ARCHITECTURE.md](ARCHITECTURE.md) for the resulting design.

| ADR | Decision |
| :--- | :--- |
| [001](#adr-001-one-standalone-class-library) | One standalone class library, `DCL.Cryptography` |
| [002](#adr-002-m01-scope-contains-no-cipher) | M01 scope contains no cipher |
| [003](#adr-003-profiles-are-explicit-data-seeds-are-provenance) | Profiles are explicit data; seeds are provenance |
| [004](#adr-004-validation-checks-correctness-and-bounds-analysis-measures-quality) | Validation checks correctness and bounds; analysis measures quality |
| [005](#adr-005-immutable-sealed-classes-with-structural-equality) | Immutable sealed classes with structural equality |
| [006](#adr-006-canonical-binary-encoding-dclp-v1-with-hard-limits) | Canonical binary encoding DCLP v1 with hard limits |
| [007](#adr-007-closed-append-only-transformation-catalogue) | Closed, append-only transformation catalogue |
| [008](#adr-008-interfaces-only-where-they-pay) | Interfaces only where they pay |
| [009](#adr-009-error-policy) | Error policy |
| [010](#adr-010-block-transformation-contract) | Block transformation contract |
| [011](#adr-011-test-strategy-and-dependencies) | Test strategy and dependencies |
| [012](#adr-012-one-set-of-profile-limits-and-explicit-profile-transport) | One set of profile limits and explicit profile transport |
| [013](#adr-013-transformation-classes-reuse-the-validators-rules) | Transformation classes reuse the validator's rules (M02) |
| [014](#adr-014-xorroundkey-owns-one-zeroizable-copy-of-its-subkey) | XorRoundKey owns one zeroizable subkey copy (M02) |
| [015](#adr-015-experimental-pipeline-is-a-composition-not-an-engine) | Experimental pipeline is a composition, not an engine (M02) |
| [016](#adr-016-extended-harness-and-oracle-based-verification) | Extended harness and oracle-based verification (M02) |
| [017](#adr-017-profile-size-terminology) | Profile size terminology (M02) |
| [018](#adr-018-deterministic-generator-v1-from-an-hmac-sha256-stream) | Deterministic generator V1 from an HMAC-SHA256 stream (M03) |
| [019](#adr-019-generator-bounds-and-explicit-failure) | Generator bounds and explicit failure (M03) |
| [020](#adr-020-static-generator-api-and-explicit-provenance-check) | Static generator API and explicit provenance check (M03) |
| [021](#adr-021-snapshot-then-validate-in-transformation-constructors) | Snapshot, then validate, in transformation constructors (M03) |

---

## ADR-001: One standalone class library

**Context.** The engine must be independent of MVC, HTTP, EF Core, Docker and UI (R6), and must be testable in isolation. The README's planned layout puts cryptography inside `DCL.Infrastructure`, next to EF Core and storage.

**Options.** (a) A folder in `DCL.Infrastructure`. (b) **One `DCL.Cryptography` class library.** (c) Several crypto projects (domain, engine, AEAD).

**Decision.** (b). `src/DCL.Cryptography` (`net10.0`) with `tests/DCL.Cryptography.Tests`. It references no DCL project; its only package is `Microsoft.Extensions.DependencyInjection.Abstractions`. Distributed by project reference, not as a NuGet package. Option (a) was rejected because it couples the engine to persistence and hosting dependencies. Option (c) was rejected because no requirement needs separate deployment or ownership.

**Consequences.** + The engine builds and tests without the web stack; a test enforces the reference rule. + The dependency direction is Infrastructure → Cryptography, never the reverse. − The README layout needs one line added for the new project. − Splitting later (for example, isolating AEAD) means moving namespaces; this is cheap while the library is small.

## ADR-002: M01 scope contains no cipher

**Context.** M01 is "Foundation and Architecture". A placeholder or simplified cipher would be mistaken for the engine and would fix an API before its behaviour is understood.

**Decision.** M01 delivers the domain model, the catalogue with its normative semantics, validation, canonical serialization with a fingerprint, the `IReversibleTransformation` contract, a reversibility test harness and DI registration. It delivers no transformation implementation, generator, pipeline, key derivation, AEAD or container.

**Consequences.** + Everything shipped in M01 is final, tested code. + M02 implements transformations against a fixed contract and an existing harness. − Until M02, nothing can encrypt. − The harness is proven only against test doubles.

## ADR-003: Profiles are explicit data; seeds are provenance

**Context.** A profile must be reproducible (R5) and recoverable at decryption. Two designs are possible: store only the generator version and seed and regenerate the profile, or store the profile itself.

**Options.** (a) Seed-only reconstruction. (b) **Explicit profile, with generator version and seed recorded for provenance.**

**Decision.** (b). A `CipherProfile` contains every transformation and its parameters. Validation, serialization and (later) decryption never run the generator. Reproducibility is a tested property of the generator: regenerating from the recorded version and seed must give the same fingerprint. Option (a) was rejected because decryption would depend on every historical generator version forever, and a generator bug or change would make existing files undecryptable.

**Consequences.** + The generator can evolve or be replaced without breaking stored data. + A profile can be validated on its own, so it is self-checking. + Manual profiles (`GeneratorVersion = 0`) support ablation experiments. − Containers grow by the profile size (typically under 2 KB, at most 66,377 bytes). − A larger parsed input crosses the trust boundary; ADR-006 bounds it. − Profiles must never contain key material, because they are public.

## ADR-004: Validation checks correctness and bounds; analysis measures quality

**Context.** A validator could reject only broken profiles, or also profiles it considers weak (non-MDS matrices, S-boxes with poor differential uniformity).

**Decision.** The validator enforces exactly two kinds of rules: (1) correctness: each descriptor is a known, non-identity bijection with well-formed parameters, the seed matches the generator version, and at least one key-mixing step exists; (2) bounds: the limits in ARCHITECTURE.md §7. Quality criteria are measured by the Analysis Lab and never cause rejection. The validator returns every error, in a fixed order, as a `ProfileValidationResult`; it does not stop at the first error. Constructors only check that values are representable (not null, not default); all other rules live in the validator, the single place where rules are defined. `Serialize`, `Deserialize` and (later) pipeline construction validate and fail closed.

**Consequences.** + One rule set, testable on its own. + Research can study weak configurations deliberately. − Code can construct an invalid profile in memory; it cannot serialize or execute one. − The "no identity transformation" rule is a correctness choice: a descriptor that does nothing misrepresents the profile.

## ADR-005: Immutable sealed classes with structural equality

**Context.** Profiles are shared across threads and used as identity (fingerprints, test vectors). C# records compare `ImmutableArray<T>` by reference, and a `with` expression can bypass constructor checks on `init` properties.

**Decision.** `CipherProfile`, `RoundDefinition` and `TransformationDescriptor` are sealed classes with get-only properties of type `ImmutableArray<T>`. Constructors take `ReadOnlySpan<T>` (with `params` for sequences) and always copy. Each implements `IEquatable<T>` with element-wise equality and a hash code cached at construction. Plain value objects without sequences (`ProfileValidationError`) are sealed records.

**Consequences.** + Thread-safe, tamper-proof after construction, correct equality. − Hand-written equality code (covered by tests). − One copy per construction, which is negligible at these sizes.

## ADR-006: Canonical binary encoding DCLP v1 with hard limits

**Context.** A profile needs exactly one byte form for storage, AEAD associated data, fingerprints and golden test vectors (R4), and parsing must be bounded (R7).

**Options.** (a) JSON: several valid encodings per profile (whitespace, ordering, number forms). (b) Protobuf or MessagePack: an added dependency, and not canonical by default. (c) **A custom length-prefixed binary layout.**

**Decision.** (c), DCLP v1 as specified in ARCHITECTURE.md §8: magic, format version, big-endian integers, no optional fields, trailing data rejected. Inputs longer than 66,377 bytes are rejected before parsing. Each count and length is checked against its limit before any allocation. The fingerprint is the lowercase hexadecimal SHA-256 of the encoding. A JSON view for the UI, if needed, belongs to the web layer and is never used as identity.

**Consequences.** + `Serialize(Deserialize(b)) == b` for every accepted `b`, and the reverse round trip holds too. + No dependency. − A custom parser must be fuzz-tested (the test plan includes prefix and bit-flip sweeps). − Changing the layout means a new format version.

## ADR-007: Closed, append-only transformation catalogue

**Context.** Profiles must stay decodable as the library evolves (R9), and the engine must never load or generate code.

**Decision.** `TransformationType` is a `byte` enum: `Unspecified = 0` (always invalid), `SubstituteBytes = 1`, `PermuteBytes = 2`, `RotateWords32 = 3`, `MixColumnsGf256 = 4`, `XorRoundKey = 5`. Their semantics are normative (ARCHITECTURE.md §6). Codes are append-only and never reused. Before the first release that writes containers, semantics may still be corrected in place; after it, a behaviour change requires a new code. Unknown codes are rejected, never skipped. There is no plug-in loading and no reflection.

**Consequences.** + An old reader fails closed on a new profile and never misinterprets it. + Each type has a written bijectivity argument. − Adding a transformation is a library release, which is intended for a bounded research engine.

## ADR-008: Interfaces only where they pay

**Context.** The README promises focused interfaces and dependency injection. An interface with one implementation and no planned second one adds indirection without enabling substitution or testing.

**Decision.** M01 has one interface, `IReversibleTransformation` (five implementations planned for M02). `ProfileValidator` and `CipherProfileSerializer` are stateless sealed classes, registered as singletons. `IProfileValidator`, `ICipherProfileSerializer`, `CipherProfileVersion` and `CipherConfiguration` are dropped. `IProfileGenerator`, `IExperimentalCipherEngine` and `IAuthenticatedEncryptionService` are deferred until a second implementation or an external boundary exists (ARCHITECTURE.md §12). `AddDclCryptography()` uses `TryAdd`, so calling it twice is harmless.

**Consequences.** + Less surface to keep stable and document. + The application layer can still inject the concrete services. − Introducing an interface later is a small refactor; this is accepted.

## ADR-009: Error policy

**Context.** Callers must tell misuse, malformed input and rule violations apart, and errors must not leak data.

**Decision.** Misuse throws standard argument exceptions. Validation returns `ProfileValidationResult`. Malformed bytes throw `ProfileFormatException` (code and offset). Rule violations at a boundary throw `InvalidProfileException` (with the result). Both derive from the abstract `DclCryptographyException`. Messages contain codes, paths and offsets only. The library has no logging dependency. Decode never throws any other exception type for any input.

**Consequences.** + Callers can catch one base type at the boundary. + A fuzz test can assert the exception-type guarantee. − The container (M03) must still collapse all failures into one uniform outcome, as SECURITY_MODEL.md requires.

## ADR-010: Block transformation contract

**Context.** M02 needs one contract for every transformation, usable from the pipeline, the harness and analysis without allocation.

**Decision.** `IReversibleTransformation { void Forward(Span<byte> state); void Inverse(Span<byte> state); }` operates in place on exactly 16 bytes (any other length throws `ArgumentException`). It is deterministic, never fails for a 16-byte input, allocates nothing per call, and is immutable and thread-safe after construction. The contract requires `Inverse(Forward(x)) = x` and `Forward(Inverse(x)) = x` for every state. Implementations that hold subkeys do not own them: the pipeline that derives the subkeys owns their lifetime and zeroization.

**Consequences.** + Minimal interface; type information stays in the descriptor. + Allocation-free hot path. − Constant-time execution is not part of the contract (accepted research non-goal).

## ADR-011: Test strategy and dependencies

**Context.** Correctness is the main product of M01, and dependencies must stay minimal (R8).

**Decision.** xUnit v3 only, plus the test SDK and `Microsoft.Extensions.DependencyInjection` for the registration test. Property tests use a seeded, reproducible harness instead of FsCheck. Assertions use xUnit's own (FluentAssertions v8 is no longer free for all uses). Golden vectors freeze the encoding. A reference test checks that the library depends only on `System.*` and the DI abstractions.

**Consequences.** + Reproducible failures (the seed and sample index are reported). + No license risk. − Sampled tests are evidence, not proof; the proof obligations are the bijectivity arguments in ARCHITECTURE.md §6.

## ADR-012: One set of profile limits and explicit profile transport

**Context.** An earlier draft of SECURITY_MODEL.md allowed 1 to 16 transformations per round and an 8 KiB profile, with the profile regenerated from the seed. The implemented format (ADR-003, ADR-006) allows 1 to 8 transformations per round, carries every parameter explicitly and has a maximum encoding of 66,377 bytes. An 8 KiB cap would reject profiles that the per-field limits permit (one substitution table alone takes 259 bytes).

**Decision.** The limits in `ProfileLimits` and `CanonicalProfileFormat` are the single source of truth: 1 to 32 rounds, 1 to 8 transformations per round, at most 256 parameter bytes per descriptor, at most 66,377 encoded bytes. SECURITY_MODEL.md section 6 is aligned to them. Only generator versions listed in `ProfileLimits.SupportedGeneratorVersions` are accepted. The container budgets the profile block separately from its fixed header.

**Consequences.** + No document contradicts the code. + The stricter per-field limits keep the 256-transformation bound implicit. − A container must accommodate a profile block of up to 66,377 bytes.

---

*Entries 013 to 017 were added in M02 (2026-12-18). Entries 001 to 012 are unchanged.*

## ADR-013: Transformation classes reuse the validator's rules

**Context.** Each transformation constructor must reject exactly what the profile validator rejects, or a profile could pass validation and fail at construction (or the reverse).

**Decision.** `ProfileValidator.CheckPermutation`, `CheckRotations` and `CheckMatrix` became `internal static`; the constructors call them and throw `ArgumentException` with the validator's fixed message. Field arithmetic is the existing internal `Gf256`; there is no second implementation in production code. Classes are `public sealed`, copy their parameters, and take `ReadOnlySpan<byte>`.

**Consequences.** + One definition of each rule. + No duplicated arithmetic. − Constructors depend on validator internals (an extracted `ParameterRules` class is possible later, see M02_REPORT technical debt).

## ADR-014: XorRoundKey owns one zeroizable copy of its subkey

**Context.** ADR-010 says the creator of a subkey owns its lifetime. A thread-safe, immutable transformation still needs the 16 bytes for every call.

**Decision.** `XorRoundKeyTransformation` copies the subkey once, implements `IDisposable`, zeroes the copy on `Dispose` and throws `ObjectDisposedException` afterwards. The pipeline (the creator) disposes the instances it builds. `ToString`, exceptions and the debugger view never show key bytes. Zeroization is best effort in managed memory (GC relocation, registers).

**Consequences.** + Exactly one copy, with a defined end of life. − `Dispose` must not race with use. − `IReversibleTransformation` does not extend `IDisposable`, so interface-only consumers must test for it.

## ADR-015: Experimental pipeline is a composition, not an engine

**Decision.** `ExperimentalTransformationPipeline.Create(profile, subkeys)` validates the profile, builds the five transformations and applies them in profile order (inverse in reverse order). It adds no mode, padding, key schedule or container, and `IExperimentalCipherEngine` stays deferred. Subkeys are supplied externally and are test material only.

## ADR-016: Extended harness and oracle-based verification

**Decision.** The harness gains rejection-without-mutation, allocation and concurrency checks and returns counts of what it checked. Every transformation is also verified against an independent oracle and, for the golden profile, against externally computed intermediate states. Mutation testing runs on an isolated copy. The obsolete M01 architecture assertion (no implementation exists) is replaced by tests that pin the exact set of implementations, their visibility and the dependency direction.

## ADR-017: Profile size terminology

**Decision.** *Maximum structurally decodable size* is 66,377 bytes (`CanonicalProfileFormat.MaxEncodedBytes`). *Maximum semantically valid size* under catalogue v1 is 66,121 bytes, because a valid profile needs one `XorRoundKey` (3 bytes) in place of a 259-byte descriptor. DCLP v1 is unchanged. Documents use these two terms.

---

*Entries 018 to 021 were added in M03 (2026-12-18).*

## ADR-018: Deterministic generator V1 from an HMAC-SHA256 stream

**Context.** Profiles are explicit data (ADR-003); the generator only has to be reproducible from a recorded seed on any platform.

**Decision.** Generator version 1 draws bytes from `HMAC-SHA256(seed, "DCL-128/v1/profile" || UInt32BE(counter) || 0x01)`, consumes them sequentially, samples with rejection (no modulo bias), shuffles with Fisher-Yates, and emits 8 rounds of 5 descriptors in a fixed generation order. The full specification is [GENERATOR_V1_SPECIFICATION.md](GENERATOR_V1_SPECIFICATION.md); it is frozen and verified by external reference vectors. No quality filter is applied (M04, M05). The seed is public and is never used as a key.

**Consequences.** + Cross-platform exact reproducibility using BCL primitives only. + A seed records a profile compactly. − Distinct seeds do not guarantee distinct profiles or distinct effective functions. − Any behavioural change needs generator version 2.

## ADR-019: Generator bounds and explicit failure

**Decision.** At most 65,536 stream blocks per call (the counter never wraps), 1,024 bytes per bounded draw, and 128 candidates per parameter set. Exhaustion throws `ProfileGenerationException` with a reason; there is no silent fallback profile. `GenerateFresh` retries with a new random seed (at most 4 seeds) only on such deterministic exhaustion.

## ADR-020: Static generator API and explicit provenance check

**Decision.** `CipherProfileGenerator` is a static class (pure function, no state, no configuration, so no DI registration or interface). `MatchesGeneratedProfile` regenerates from the profile's own seed and compares; decoding never calls it, and version 1 in a stored profile is not proof of origin. The byte-source seam is internal and used by tests only; validation always runs on the result.

## ADR-021: Snapshot, then validate, in transformation constructors

**Context.** External audit D-06: constructors validated a caller-owned span and copied afterwards.

**Decision.** Constructors check the length, take a private snapshot, validate that snapshot and derive inverse tables and matrices from it, so validation and execution use the same captured values. Mutation of the caller's memory during the copy is unsupported.

---

*Entries 022 to 025 were added in M04 (2026-12-18).*

## ADR-022: Shared parameter draws extracted from generator V1

**Context.** Generator version 2 repeats steps B to E and the round layout of version 1.

**Decision.** The permutation, rotation and mixing-matrix draws and the round assembly moved unchanged into the internal `ProfileParts`, used by both generators. `CipherProfileGenerator` keeps its public API and constants. `HmacSha256ByteStream` takes the label as a parameter (V1 default).

**Consequences.** + No duplicated draw logic. − A change in `ProfileParts` affects both versions; the three V1 vectors, the V1 external distributions and the 1,000-seed fingerprint comparison with the independent V1 oracle guard against that.

## ADR-023: Generator V2 uses affine-equivalent AES S-boxes without metric-based rejection

**Context.** Random permutations have differential uniformity 10 to 18 and nonlinearity 80 to 98 (M04 study); a rejection loop on observed delta or NL would need many candidates and would make the output depend on an analysis routine.

**Decision.** `S(x) = B(AES(A(x) XOR u)) XOR v` with invertible `A`, `B` drawn by a bounded rank check on 8 raw bytes. The only rejection is invertibility. The invariants follow from affine equivalence.

**Consequences.** + delta 4, NL 112, degree 7 by construction. − The construction is not new, it ranges only over the affine-equivalence class of one S-box, fixed points are uncontrolled, and the tables are known to be AES-equivalent to an attacker. No security claim.

## ADR-024: SBoxAnalyzer is internal research code with a naive test oracle

**Decision.** `SBoxAnalyzer` (DDT, Walsh by fast transform, LAT, nonlinearity, Moebius degree, fixed points, cycles) is internal and separate from the pipeline and the validator. The straightforward implementation used to cross-check it lives only in the test project, and a Python oracle repeats the metrics over the full study.

## ADR-025: Supported generator versions are 0, 1 and 2; labels prove nothing (superseded by ADR-030, which adds version 3)

**Decision.** `ProfileLimits.SupportedGeneratorVersions` becomes `[0, 1, 2]`. Decoding stays structural. `MatchesGeneratedProfile` of each generator is the only provenance check, and each returns false for the other version's label.

## ADR-026: Explicit zeroing of stackalloc buffers that are read before written (finding D-08)

**Context.** The external M04 audit found that `SBoxAnalyzer.IsBijective` and `SBoxAnalyzer.CycleLengths` allocated `Span<bool> seen = stackalloc bool[Size]` and read it before writing it. C# does not guarantee zero-initialised `stackalloc` memory (for example under `[SkipLocalsInit]`, or with a different compiler setting or runtime).

**Classification.** Portability and correctness defect (undefined input state), not a defect of any published result: the independent external reproduction confirmed every M04 experimental output (2,256 profile fingerprints, 18,048 table fingerprints, 2,048 holdout S-box metrics, zero discrepancies). On the current runtime the buffers happened to be zero.

**Decision.** `seen.Clear()` after both allocations. All other `stackalloc` sites were reviewed for read-before-write: the validator buffer was already cleared; `DifferentialUniformity` clears per row; the Walsh, Moebius, HMAC-input, permutation, rotation, matrix, order, rows, rank and inversion buffers are fully written before any read. No other change was justified.

**Regression coverage.** Behavioural tests on a deliberately dirtied stack, plus a source-level guard that every `stackalloc bool` is cleared on the next line and that the number of such sites is exactly three. Honest limitation: on the default runtime the behavioural tests also pass without the fix (the runtime zeroes locals); only the source-level guard fails without it, which was verified by removing the fix.

---

*Entries 027 to 031 were added in M05 (2026-12-18).*

## ADR-027: Generator V3 is V2 with a Cauchy mixing matrix and its own stream label

**Decision.** V3 reuses steps A, B, C and E of V2 unchanged and replaces step D (the mixing matrix) by a Cauchy matrix `1 / (x_i XOR y_j)` over eight distinct elements chosen by a partial forward Fisher-Yates shuffle (eight `Sample(256 - i)` draws). Label `DCL-128/v3/profile`, generator version 3, DCLP format version 1 and profile size 2,505 bytes unchanged. V1 and V2 stay frozen; the only edit to V2 source is the visibility of `DrawInvertibleMatrix` (`private` to `internal`), guarded by the V1/V2 vectors and fingerprints.

**Why.** Every square submatrix of a Cauchy matrix is non-singular (self-contained proof in the specification), so MDS holds with no rejection and a fixed byte budget; this avoids making generation depend on an analysis routine (compare the research comparison in M05_RESEARCH_RESULTS.md).

**Consequences.** + 100 % MDS by construction. − The matrix space is the Cauchy family (about 2^55.8 matrices), publicly structured; V3 is experimental and is not claimed to be more secure than AES.

## ADR-028: Exact diffusion analysis is internal research code, separated from the cipher

**Decision.** `Gf256Matrix`, `DiffusionAnalyzer` and `BinaryLinearMap128` are `internal`, in the `Analysis` namespace, not called by encryption, decryption, decoding or validation. The branch number uses the support-rank criterion (240 pairs for a 4x4 matrix), MDS uses all 69 minors (Laplace), so two different algorithms must agree; a third method (all vectors of weight at most 2 for `M` and `M^-1`) lives in the tests. Singular matrices: branch numbers throw `ArgumentException`; rank, submatrices and `IsMds` are defined (`IsMds` is false).

## ADR-029: The whole 128-bit round layer is analysed from the real transformations

**Decision.** The 128x128 binary matrix is built by applying the actual `Forward` of the profile's stages in the profile's order to the 128 one-bit states (bit index `8 * byte + bit`). The exact byte-weight branch number is searched with the binary support-rank criterion up to a cap; a result at the cap is reported as a lower bound `cap + 1`. Single-byte minima are reported only as upper bounds. A two-round active-S-box lower bound is stated only as the proved lemma (`a_r + a_{r+1} >= B(L_r)`); the AES wide-trail guarantee is not used.

## ADR-030: A decoded V3 label is not provenance; V3 validation stays structural

**Decision.** `ProfileLimits.SupportedGeneratorVersions` becomes `[0, 1, 2, 3]`. The validator does not check MDS or any quality property for V3 (that would add an analysis dependency to deserialization); `CipherProfileGeneratorV3.MatchesGeneratedProfile` regenerates from the seed and is the only provenance check, and each `MatchesGeneratedProfile` returns false for the other versions' labels.

## ADR-031: Independent oracle, external vectors and mutation tests are first-class deliverables

**Decision.** The external V3 vectors and the V1/V2/V3 distributions are asserted in tests and never used by analysis code; a self-contained Python oracle (generator, branch numbers by three methods, whole-round layers) reproduces them, and `crosscheck_m05.py` compares the C# and Python profile fingerprints, all mixing matrices with their branch numbers, the V3 S-box metrics and the whole-round results of the seeds both sides computed (0 discrepancies); the matrix-method comparison and the V1/V2 S-box and rejection statistics are not cross-checked; the oracle, the C# code and the specification come from one project team, so agreement shows consistency with the specification, not that the specification is right; a mutation runner (`run_mutations_m05.py`) counts a mutation as detected only if it builds, the tests run and at least one test fails.

## Review corrections (M05)

The mathematical review asked for the A/B bit convention, the DCLP parameter layout and the redraw semantics of rejected candidates to be written in the specification, for the proof of the Cauchy lemma to avoid residues, and for the capped-search lower bound to be stated in the multi-round bound; all were applied.

## ADR-032: The analysis namespace sits above Transformations (clarifies ADR-028 and ADR-029)

**Decision.** `DCL.Cryptography.Analysis` is removed from the "lower layers" of architecture test A5: `BinaryLinearMap128.FromRound` constructs the real transformation stages in order to analyse them. The reverse direction is enforced by the new test A8: no type outside `Analysis` references an `Analysis` type in a signature, field or local. **Limit.** Both tests inspect typed signatures and locals, not every call in the IL; the absence of any other user was also confirmed by a grep of `src/`. V3 deliberately calls the frozen V2 `DrawInvertibleMatrix` (made `internal`); moving the shared draws into `ProfileParts` is deferred to a later refactor protected by the frozen vectors.

## ADR-033: Generator V4 is layer-aware; V0 to V3 stay frozen (M06)

**Decision.** Generator V4 (stream label `DCL-128/v4/profile`, generator version 4) keeps the V2/V3 affine S-box, the V3 Cauchy matrix and the shuffled stage order, replaces the byte permutation by a column-complete permutation (24 bounded draws, no rejection) and restricts the rotation amounts to `8 * Sample(4)`, which are byte permutations. Every V4 round layer then has `B_diff = B_lin = 5` (GENERATOR_V4_SPECIFICATION.md Theorem 2, re-derived in M06_PROOF_REVIEW.md). DCLP version 1 and the 2,505-byte profile are unchanged; the byte-consumption order is frozen in the specification and an independent Python oracle supplies the vectors. Cost: the permutation space shrinks to `24^8` (about `2^36.7`). **Not claimed:** security, or any advantage over AES.

## ADR-034: Supported generator versions become [0, 1, 2, 3, 4]; supersedes the version lists of ADR-025 and ADR-030

**Decision.** `ProfileLimits.SupportedGeneratorVersions` is `[0, 1, 2, 3, 4]`. Validation stays structural, a generator-version label is not provenance (only `CipherProfileGeneratorV4.MatchesGeneratedProfile` is), and decoding never calls a generator. A DCLP file with generator version 4 that was rejected before M06 is now accepted when it is structurally valid.

## ADR-035: `ByteSupportTrailAnalyzer` is internal research code in `Analysis` (position of ADR-032)

**Decision.** The byte-support dynamic program is internal research code. Its result is a lower bound in a relaxed model (necessary MDS condition, S-box tables ignored), valid only for byte-aligned layers, never a trail or security bound. It is checked against AES minima (1, 5, 9, 25), against a naive enumeration (`tools/research/test_m06_byte_dp.py`, a test with real layers), against a second implementation in Python on 896 windows, and by mutation testing. Lesson recorded: an AES-only self-test cannot detect an inverted output permutation because AES has an identity output permutation; every such analyser needs a test with non-identity permutations.

## ADR-036: Key schedule v1: two-level HKDF-SHA-256 with the round index and count in `info` (M07)

**Decision.** KEY_SCHEDULE_SPECIFICATION.md is frozen: `K_A` and `K_T` from `HKDF.DeriveKey(SHA256, MK, 32, salt, label)`, round keys `K[k]` and the CBC IV from `HKDF.Expand` keyed by `K_T`, labels `DCL-128/v1/aead || mode || aeadId`, `DCL-128/v1/transform`, `DCL-128/v1/roundkeys || U16(k) || U16(n)`, `DCL-128/v1/iv || U16(n)`. The seed is public and never key material; profile diversity is not secrecy. Resolves the nine open questions of KEY_SCHEDULE_RESEARCH.md (KS-1 chosen, no mode in the `K_T` label, no trailing key addition in M07, IV derived from `K_T`). **Not claimed:** any security of the DCL-128 cipher or schedule beyond the assumptions inherited from HKDF-SHA-256.

## ADR-037: Layered provisional envelope; AEAD outermost, tag verified before any inner step (M07)

**Decision.** AEAD_SPECIFICATION.md is frozen for M07: AES-256-GCM or ChaCha20-Poly1305 (no negotiation, no fallback), AAD = the 90 exact header bytes, one key per container, two public failure outcomes. On decrypt, `K_T`, the profile, round keys and the inner inverse are not touched before the tag verifies. The envelope (magic `DCLX`, version 0) is a provisional test format and is **not** the `.dcl` container, whose format is decided in M08.

## ADR-038: DCL-128 inner layer uses CBC with a derived IV and PKCS#7 padding (M07)

**Decision.** ENCRYPTION_ENGINE_SPECIFICATION.md is frozen: CBC over the V4 pipeline, IV from `K_T`, PKCS#7 always applied, 64 MiB plaintext cap, whole-message in memory, all-or-nothing. Standard constructions only; no claim about the security of the block function or the composition.

## ADR-039: `.dcl` container version 1: fixed header, seed instead of a profile block, AEAD-only default (M08)

**Decision.** DCL_CONTAINER_SPECIFICATION.md is frozen: 96-byte fixed header (all of it AAD), no TLV, profile = generator version + seed, no file name, no passwords, no key commitment, 64 MiB cap, mode 1 (standard AEAD only) as the default. It replaces the `DCLX` envelope of ADR-037 without a reader for old files, and supersedes ADR-003 for the container only. The reasons are in section 10 of the specification. **Consequence.** Any new field or algorithm needs format version 2.

## ADR-040: Publication through native no-replace operations; key files verified before writing (M08)

**Decision.** The CLI publishes outputs with `MoveFileEx`, `renameat2`, `renamex_np` or `link`, never with a check followed by a rename, and fails if none is available. `keygen` reads the applied permissions back before the key is written and refuses file systems that ignore them unless `--allow-unprotected` is given. **Limit.** The macOS path has not been executed (PORTABILITY_REPORT.md).
