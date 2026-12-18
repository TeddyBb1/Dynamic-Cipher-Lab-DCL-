using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>MixColumnsGf256</c>: each column <c>x = s[4c..4c+3]</c> becomes <c>M x</c> over GF(2^8) (polynomial 0x11B), with <c>M</c> row-major
/// (<c>x'[r] = XOR over k of M[4r+k] * x[k]</c>). The inverse multiplies by <c>M^-1</c>, computed once at construction.
/// Invertibility is not diffusion quality. Immutable and thread-safe; allocates nothing (up to 16 field multiplications per column).
/// </summary>
public sealed class MixColumnsGf256Transformation : IReversibleTransformation
{
    private readonly byte[] _matrix;
    private readonly byte[] _inverseMatrix;

    /// <summary>Creates the transformation and copies <paramref name="matrix"/>.</summary>
    /// <param name="matrix">16 bytes, row-major; an invertible, non-identity matrix over GF(2^8).</param>
    /// <exception cref="ArgumentException">The length is not 16, the matrix is singular, or it is the identity.</exception>
    public MixColumnsGf256Transformation(ReadOnlySpan<byte> matrix)
    {
        TransformationGuard.RequireParameterLength(TransformationType.MixColumnsGf256, matrix, nameof(matrix));

        // Snapshot first, then validate and derive both matrices from that exact snapshot (concurrent mutation of the caller's span during the copy is unsupported).
        _matrix = matrix.ToArray();
        TransformationGuard.RequireNoError(ProfileValidator.CheckMatrix(_matrix, "parameters"), nameof(matrix));
        _inverseMatrix = new byte[16];
        if (!Gf256.TryInvert4x4(_matrix, _inverseMatrix))
        {
            throw new InvalidOperationException("A matrix accepted by the validator must be invertible.");
        }
    }

    /// <inheritdoc />
    public void Forward(Span<byte> state) => Apply(state, _matrix);

    /// <inheritdoc />
    public void Inverse(Span<byte> state) => Apply(state, _inverseMatrix);

    /// <summary>Returns the type name only.</summary>
    public override string ToString() => nameof(MixColumnsGf256Transformation);

    private static void Apply(Span<byte> state, byte[] m)
    {
        TransformationGuard.RequireBlock(state);
        for (var c = 0; c < 4; c++)
        {
            var column = state.Slice(4 * c, 4);
            byte x0 = column[0], x1 = column[1], x2 = column[2], x3 = column[3];
            for (var r = 0; r < 4; r++)
            {
                column[r] = (byte)(Gf256.Multiply(m[(4 * r)], x0)
                    ^ Gf256.Multiply(m[(4 * r) + 1], x1)
                    ^ Gf256.Multiply(m[(4 * r) + 2], x2)
                    ^ Gf256.Multiply(m[(4 * r) + 3], x3));
            }
        }
    }
}
