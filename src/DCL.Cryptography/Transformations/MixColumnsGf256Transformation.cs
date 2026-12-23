using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>MixColumnsGf256</c>: each column <c>x = s[4c..4c+3]</c> becomes <c>M x</c> over GF(2^8) (polynomial 0x11B), with <c>M</c> row-major
/// (<c>x'[r] = XOR over k of M[4r+k] * x[k]</c>). The inverse multiplies by <c>M^-1</c>, computed once at construction.
/// Invertibility is not diffusion quality. Immutable and thread-safe; allocates nothing.
/// <para>
/// Implementation (M10): multiplication by a fixed matrix is linear over GF(2), so a column, read as a 32-bit word (byte r at bits 8r..8r+7), maps to
/// <c>XOR over k of bit_k(x) * W[k]</c>, where <c>W[k]</c> is the image of the single bit k. The 32 words are computed once per matrix; a block is then
/// 32 masked XORs on the four columns at once (<see cref="Vector128"/>, or a scalar loop where vectors are not accelerated). There is no branch and no
/// memory index that depends on the state; this is not a measured constant-time guarantee. <see cref="ApplyReference"/> keeps the original
/// field-arithmetic definition for differential tests.
/// </para>
/// </summary>
public sealed class MixColumnsGf256Transformation : IReversibleTransformation
{
    private const int Bits = 32;
    private readonly byte[] _matrix;
    private readonly byte[] _inverseMatrix;
    private readonly uint[] _forward;
    private readonly uint[] _inverse;
    private readonly Vector128<uint>[] _forwardVectors;
    private readonly Vector128<uint>[] _inverseVectors;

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

        _forward = BitImages(_matrix);
        _inverse = BitImages(_inverseMatrix);
        _forwardVectors = Array.ConvertAll(_forward, Vector128.Create);
        _inverseVectors = Array.ConvertAll(_inverse, Vector128.Create);
    }

    /// <summary>Gets a value indicating whether the vector path is used on this machine (otherwise the scalar loop; both give the same bytes).</summary>
    internal static bool VectorPath => Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian;

    /// <inheritdoc />
    public void Forward(Span<byte> state) => Apply(state, _forward, _forwardVectors);

    /// <inheritdoc />
    public void Inverse(Span<byte> state) => Apply(state, _inverse, _inverseVectors);

    /// <inheritdoc />
    public override string ToString() => nameof(MixColumnsGf256Transformation);

    /// <summary>The original definition (field multiplications); reference for tests only.</summary>
    internal static void ApplyReference(Span<byte> state, ReadOnlySpan<byte> m)
    {
        TransformationGuard.RequireBlock(state);
        for (var c = 0; c < 4; c++)
        {
            var column = state.Slice(4 * c, 4);
            byte x0 = column[0], x1 = column[1], x2 = column[2], x3 = column[3];
            for (var r = 0; r < 4; r++)
            {
                column[r] = (byte)(Gf256.Multiply(m[4 * r], x0)
                    ^ Gf256.Multiply(m[(4 * r) + 1], x1)
                    ^ Gf256.Multiply(m[(4 * r) + 2], x2)
                    ^ Gf256.Multiply(m[(4 * r) + 3], x3));
            }
        }
    }

    /// <summary>The scalar path, used where <see cref="Vector128"/> is not accelerated; internal so that tests can run it on every machine.</summary>
    internal void ForwardScalar(Span<byte> state) => ApplyScalar(state, _forward);

    /// <summary>The scalar inverse path (see <see cref="ForwardScalar"/>).</summary>
    internal void InverseScalar(Span<byte> state) => ApplyScalar(state, _inverse);

    /// <summary><c>W[8j + i]</c> = the column <c>M e</c> for the input byte j = 2^i, as a word with output byte r at bits 8r..8r+7.</summary>
    private static uint[] BitImages(byte[] m)
    {
        var images = new uint[Bits];
        for (var j = 0; j < 4; j++)
        {
            for (var i = 0; i < 8; i++)
            {
                uint word = 0;
                for (var r = 0; r < 4; r++)
                {
                    word |= (uint)Gf256.Multiply(m[(4 * r) + j], (byte)(1 << i)) << (8 * r);
                }

                images[(8 * j) + i] = word;
            }
        }

        return images;
    }

    private static void Apply(Span<byte> state, uint[] images, Vector128<uint>[] vectors)
    {
        TransformationGuard.RequireBlock(state);
        if (!VectorPath)
        {
            ApplyScalar(state, images);
            return;
        }

        var x = Vector128.Create((ReadOnlySpan<byte>)state).AsUInt32(); // element c = column c, little-endian
        var one = Vector128<uint>.One;
        var y = Vector128<uint>.Zero;
        for (var k = 0; k < Bits; k++)
        {
            var mask = Vector128<uint>.Zero - (Vector128.ShiftRightLogical(x, k) & one); // all ones where bit k of the column is set
            y ^= mask & vectors[k];
        }

        y.AsByte().CopyTo(state);
    }

    private static void ApplyScalar(Span<byte> state, uint[] images)
    {
        TransformationGuard.RequireBlock(state);
        for (var c = 0; c < 4; c++)
        {
            var column = state.Slice(4 * c, 4);
            var x = BinaryPrimitives.ReadUInt32LittleEndian(column);
            uint y = 0;
            for (var k = 0; k < Bits; k++)
            {
                y ^= (0u - ((x >> k) & 1u)) & images[k];
            }

            BinaryPrimitives.WriteUInt32LittleEndian(column, y);
        }
    }
}
