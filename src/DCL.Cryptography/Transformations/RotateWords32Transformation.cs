using System.Buffers.Binary;
using System.Numerics;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>RotateWords32</c>: word <c>w</c> (<c>s[4w..4w+3]</c>, little-endian) is rotated left by <c>r[w]</c> bits; the inverse rotates right.
/// Each amount is 0..31 and at least one is non-zero. Immutable and thread-safe; allocates nothing.
/// </summary>
public sealed class RotateWords32Transformation : IReversibleTransformation
{
    private const int Words = 4;
    private readonly int[] _amounts;

    /// <summary>Creates the transformation from four rotation amounts.</summary>
    /// <param name="amounts">Four amounts, each 0..31, not all zero.</param>
    /// <exception cref="ArgumentException">The length is not 4, an amount exceeds 31, or all amounts are zero.</exception>
    public RotateWords32Transformation(ReadOnlySpan<byte> amounts)
    {
        TransformationGuard.RequireParameterLength(TransformationType.RotateWords32, amounts, nameof(amounts));

        // Snapshot first, then validate and derive from that exact snapshot (concurrent mutation of the caller's span during the copy is unsupported).
        var snapshot = amounts.ToArray();
        TransformationGuard.RequireNoError(ProfileValidator.CheckRotations(snapshot, "parameters"), nameof(amounts));

        _amounts = new int[Words];
        for (var i = 0; i < Words; i++)
        {
            _amounts[i] = snapshot[i];
        }
    }

    /// <inheritdoc />
    public void Forward(Span<byte> state)
    {
        TransformationGuard.RequireBlock(state);
        for (var w = 0; w < Words; w++)
        {
            var slice = state.Slice(4 * w, 4);
            BinaryPrimitives.WriteUInt32LittleEndian(slice, BitOperations.RotateLeft(BinaryPrimitives.ReadUInt32LittleEndian(slice), _amounts[w]));
        }
    }

    /// <inheritdoc />
    public void Inverse(Span<byte> state)
    {
        TransformationGuard.RequireBlock(state);
        for (var w = 0; w < Words; w++)
        {
            var slice = state.Slice(4 * w, 4);
            BinaryPrimitives.WriteUInt32LittleEndian(slice, BitOperations.RotateRight(BinaryPrimitives.ReadUInt32LittleEndian(slice), _amounts[w]));
        }
    }

    /// <summary>Returns the type name only.</summary>
    public override string ToString() => nameof(RotateWords32Transformation);
}
