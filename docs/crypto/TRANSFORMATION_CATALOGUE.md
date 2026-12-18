# Transformation catalogue v1: implementations (M02)

Normative semantics are in [DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md) section 5; the mathematics is in [MATHEMATICAL_FOUNDATIONS.md](MATHEMATICAL_FOUNDATIONS.md). This page maps each catalogue code to its class. All classes are in namespace `DCL.Cryptography.Transformations`, are `public sealed`, implement `IReversibleTransformation`, work in place on exactly 16 bytes, and are immutable and thread-safe after construction. Valid `Forward`/`Inverse` calls allocate nothing on the managed heap. Experimental: no security claim.

| Code | Class | Constructor | Parameter rule | Extra |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `SubstituteBytesTransformation` | `(ReadOnlySpan<byte> table)` | 256 bytes, non-identity permutation of 0..255 | Inverse table built once; table copied |
| 2 | `PermuteBytesTransformation` | `(ReadOnlySpan<byte> permutation)` | 16 bytes, non-identity permutation of 0..15 | `out[i] = in[p[i]]`; inverse permutation built once |
| 3 | `RotateWords32Transformation` | `(ReadOnlySpan<byte> amounts)` | 4 bytes, each 0..31, not all zero | Little-endian words; left rotation forward |
| 4 | `MixColumnsGf256Transformation` | `(ReadOnlySpan<byte> matrix)` | 16 bytes row-major, invertible over GF(2^8)/0x11B, not identity | Inverse matrix built once; reuses internal `Gf256` |
| 5 | `XorRoundKeyTransformation` | `(ReadOnlySpan<byte> subkey)` | exactly 16 bytes of externally supplied material | `IDisposable`: owns one private copy and zeroes it on `Dispose` |
| n/a | `ExperimentalTransformationPipeline` | `Create(CipherProfile, ReadOnlySpan<byte> subkeys)` | validated profile + 16 bytes per `XorRoundKey` descriptor | Composition; `IDisposable` |

## Rules shared by all classes

- Constructors reuse the profile validator's own rule functions, so a descriptor is accepted by the constructor exactly when the validator accepts it. Invalid parameters throw `ArgumentException` with a fixed message (code and counts, never parameter bytes). Nothing is silently corrected.
- A state of any other length throws `ArgumentException` **before** any byte is written.
- `ToString()` returns the type name only.

## XorRoundKey lifetime

1. The caller supplies 16 bytes; the constructor makes exactly one private copy. The caller keeps ownership of its own buffer and should clear it.
2. `Dispose()` zeroes the private copy (`CryptographicOperations.ZeroMemory`) and later calls throw `ObjectDisposedException`. `Dispose` is idempotent.
3. `Dispose` must not run concurrently with `Forward`/`Inverse`.
4. Managed-memory limitation: the garbage collector may move the array before zeroing, and the JIT may keep key bytes in registers or stack slots, so zeroization is best effort.
5. The pipeline owns the `XorRoundKey` instances it creates and zeroes them on `Dispose` and when `Create` fails.
6. `IReversibleTransformation` does not extend `IDisposable`; a consumer holding only the interface must test for `IDisposable`.

## Pipeline

`Create` validates the profile (`InvalidProfileException` on failure), requires `16 × (number of XorRoundKey descriptors)` subkey bytes (`ArgumentException` otherwise), then builds the steps. `Forward` applies them in profile order (rounds are only grouping), `Inverse` in reverse order; the k-th `XorRoundKey` descriptor uses subkey `K[k]` = bytes `16k..16k+15`. It adds no mode of operation, padding, key schedule, authentication or container, and DCLP v1 serialization is unchanged.

## Reproducible example

Profile `GoldenVectors.Vector2` (DCLP bytes in the test project), input `000102030405060708090a0b0c0d0e0f`, synthetic subkey `f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`:

| After | State |
| :--- | :--- |
| SubstituteBytes | `637c777bf26b6fc53001672bfed7ab76` |
| PermuteBytes | `76abd7fe2b670130c56f6bf27b777c63` |
| MixColumnsGf256 | `23a77101ced61e7bb95471af70725140` |
| RotateWords32 | `8091d3b87bced61e5e73a9e201c1c945` |
| XorRoundKey | `7060214b8f3b20e9a68a5319fd3c37ba` |

These values come from an external implementation; the independent Python derivation made during review and the test `ReferenceVectorTests` both reproduce them. They check semantics only.
