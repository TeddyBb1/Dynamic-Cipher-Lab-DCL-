# M01 Report: Foundation and Architecture

Project: Dynamic Cipher Lab (DCL), experimental engine DCL-128. Member 1, cryptographic engine. Date: 2026-12-17. Branch: `feature/crypto-engine` (nothing committed).

## 1. Scope

M01 delivers the foundation of `DCL.Cryptography`: the profile domain model, validation, canonical profile serialization, the `IReversibleTransformation` contract, a reproducible reversibility harness (test project) and the research and security documentation. **No cipher is implemented** and no security claim is made. M02 onwards is not started.

## 2. Delivered

| Area | Result |
| :--- | :--- |
| Library | `src/DCL.Cryptography` (net10.0, nullable, warnings as errors, one dependency: DI abstractions) |
| Domain | `TransformationType`, `TransformationCatalog`, `TransformationDescriptor`, `RoundDefinition`, `CipherProfile`, `ProfileLimits` (immutable, defensive copy, element-wise equality) |
| Mathematics | internal `Gf256` (polynomial 0x11B, inverse, 4x4 matrix inversion) |
| Validation | `ProfileValidator`, `ProfileValidationResult`, `ProfileValidationError`, 11 append-only error codes |
| Serialization | `CipherProfileSerializer`, DCLP v1 canonical format, SHA-256 fingerprint, frozen golden vectors |
| Contract | `IReversibleTransformation` (no implementation yet) |
| DI | `AddDclCryptography()` |
| Tests | `tests/DCL.Cryptography.Tests`, xunit v3, 147 tests |
| Docs | Architecture, Decisions (ADR-001..012), Security model, Integration contract, DCL-128 specification (draft), Research roadmap, Research references |

Deliberately dropped or deferred (see DECISIONS.md): `IProfileValidator`, `ICipherProfileSerializer`, `CipherProfileVersion`, `CipherConfiguration`, `IProfileGenerator`, `IExperimentalCipherEngine`, `IAuthenticatedEncryptionService`.

## 3. Verification evidence

Environment: .NET SDK 10.0.405, Windows 11.

| Command (run from `tests/DCL.Cryptography.Tests`) | Result |
| :--- | :--- |
| `dotnet restore` | success |
| `dotnet build -c Release --no-incremental` | 0 warnings, 0 errors |
| `dotnet test -c Release` | 147 total, 147 passed, 0 failed, 0 skipped |
| `dotnet list package --vulnerable --include-transitive` (library) | no vulnerable packages |
| Secret scan (gitleaks, no-git mode) | no leaks |
| Fuzz probe, 300,000 mutated inputs (throwaway, outside the repository) | only `ProfileFormatException`, `InvalidProfileException` or a valid profile; accepted inputs re-serialize byte-identically |
| Mutation probes (5, on a copy) | 3 killed, 2 survivors; both fixed afterwards and re-verified by the implementer |

`git diff` on tracked files is empty; all M01 files are new and untracked. Note: running `dotnet test` from the repository root fails on .NET 10 with xunit v3 unless the Microsoft.Testing.Platform opt-in (`global.json`) is in the test folder; run from inside the test project or use `dotnet run --project tests/DCL.Cryptography.Tests -c Release`.

Golden vectors: vector 1 (20 bytes) fingerprint `57a0e51d66826d7dffb9073a99cd473d91f7e5b2e862e00985b0d973f593a832`; vector 2 (350 bytes) fingerprint `161b8d8dfe9809fbb0a1c770eab8c9465ab6a7c535827d3a39a30fab229c674a`. Both were recomputed independently.

## 4. Independent reviews and corrections

| Review | Verdict | Main findings | Resolution |
| :--- | :--- | :--- | :--- |
| Architecture | Approve with nits | Documents disagreed on limits (1..16 / 8 KiB vs 1..8 / 66,377 bytes); missing consumer guidance; double work for bytes + fingerprint; path strings built eagerly | Limits reconciled (ADR-012); consumer guidance added; last two deferred (section 6) |
| Application security | Pass with conditions | Caller-memory race in constructors (Low); any generator version accepted (Low) | Both fixed with tests that fail before the fix |
| QA | No Critical/High | Equality tests masked by hash shortcut; vector-2 truncation offsets weakly asserted; `Largest()` assertion | Fixed; `Largest()` is 66,121 bytes (a valid profile needs a key-mixing step), asserted exactly |
| Re-review of corrections | Approve | Three stale doc sentences | Corrected |

## 5. Research summary

Per-key S-boxes, key-dependent permutations, GF diffusion and Feistel/SPN/Lai-Massey structures are established (Blowfish, Twofish, Rijndael). The only possibly original element is generating a complete, validated cipher structure per file as a first-class design; novelty is an open question after a shallow search. Several primary sources could not be opened and are labelled as such in RESEARCH_REFERENCES.md. The preliminary Python observations (44.30 / 64.18 / 64.22 / 22.00 average changed bits; 128,000 comparisons per configuration; 516,000 inverses) are externally supplied, unkeyed, not reproduced here and are no security evidence.

## 6. Known limitations and technical debt

- No transformation, generator, key schedule, AEAD or container exists; nothing can encrypt yet.
- `IReversibleTransformation` promises (no allocation per call, thread safety) are not yet checked by the harness.
- The validator builds path strings for every descriptor even when valid (about 500 small strings per full profile).
- No single call returns canonical bytes and fingerprint together (two encodings per save).
- Error enums have no zero member.
- Container header budget for a profile block of up to 66,377 bytes is to be settled in the container milestone.
- Sampled tests are evidence, not proof; proof obligations are in ARCHITECTURE.md.
- Several literature sources are unverified.

## 7. Recommendations for M02

1. Implement the five catalogue transformations against `IReversibleTransformation` and run every one through `ReversibilityHarness`, adding exhaustive checks where the domain is small (S-box, permutation, rotation).
2. Add allocation and thread-safety checks to the harness first.
3. Compute the max-DDT, max-LAT and branch-number metrics as analysis code, separate from validation (hypotheses H1 to H3 in RESEARCH_ROADMAP.md).
4. Decide the round composition and key schedule before any generator work.

## 8. Addendum: external audit corrections (applied before M02)

Verified individually and corrected in the M01 checkpoint commit: D-01 documentation alignment (8 KiB / 16-transformation drafts, generator versions, milestone labels); D-03 explicit `Clear` of the stack-allocated `seen` buffer in `ProfileValidator.CheckPermutation` (other stack buffers are fully written before use: `Gf256.TryInvert4x4` copies/clears its buffers); D-04 size terminology (66,377 structurally decodable; 66,121 semantically valid), see ADR-017; D-05 root-level test command and `scripts/test-crypto.ps1`. D-02 (obsolete architecture assertion) was retained for the checkpoint and replaced in M02. The M01 suite grew from 147 to 149 tests (two regression tests).
