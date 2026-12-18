using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>PermuteBytes</c>: <c>out[i] = in[p[i]]</c>, where <c>p</c> is a non-identity permutation of 0..15.
/// The inverse is <c>out[j] = in[q[j]]</c> with <c>q[p[i]] = i</c>, so <c>p[q[j]] = j</c>. A 16-byte stack copy is the only temporary storage.
/// Immutable and thread-safe; <c>Forward</c> and <c>Inverse</c> allocate nothing on the managed heap.
/// </summary>
public sealed class PermuteBytesTransformation : IReversibleTransformation
{
    private readonly byte[] _permutation;
    private readonly byte[] _inversePermutation;

    /// <summary>Creates the transformation and copies <paramref name="permutation"/>.</summary>
    /// <param name="permutation">16 bytes forming a non-identity permutation of 0..15.</param>
    /// <exception cref="ArgumentException">The length is not 16, the table is not a permutation, or it is the identity.</exception>
    public PermuteBytesTransformation(ReadOnlySpan<byte> permutation)
    {
        TransformationGuard.RequireParameterLength(TransformationType.PermuteBytes, permutation, nameof(permutation));

        // Snapshot first, then validate and derive from that exact snapshot (concurrent mutation of the caller's span during the copy is unsupported).
        _permutation = permutation.ToArray();
        TransformationGuard.RequireNoError(ProfileValidator.CheckPermutation(_permutation, 16, "parameters"), nameof(permutation));
        _inversePermutation = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            _inversePermutation[_permutation[i]] = (byte)i;
        }
    }

    /// <inheritdoc />
    public void Forward(Span<byte> state) => Apply(state, _permutation);

    /// <inheritdoc />
    public void Inverse(Span<byte> state) => Apply(state, _inversePermutation);

    /// <summary>Returns the type name only.</summary>
    public override string ToString() => nameof(PermuteBytesTransformation);

    private static void Apply(Span<byte> state, byte[] source)
    {
        TransformationGuard.RequireBlock(state);
        Span<byte> input = stackalloc byte[ProfileLimits.BlockSizeBytes];
        state.CopyTo(input);
        for (var i = 0; i < ProfileLimits.BlockSizeBytes; i++)
        {
            state[i] = input[source[i]];
        }
    }
}
