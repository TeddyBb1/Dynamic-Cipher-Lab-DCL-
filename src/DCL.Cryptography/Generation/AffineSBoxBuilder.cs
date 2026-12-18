using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Builds the affine-equivalent AES S-box <c>S(x) = B(AES(A(x) XOR u)) XOR v</c>. For invertible <c>A</c> and <c>B</c> the result is a permutation with the
/// same differential uniformity (4), vectorial nonlinearity (112) and algebraic degree (7) as the AES S-box (see GENERATOR_V2_SPECIFICATION.md).
/// </summary>
internal static class AffineSBoxBuilder
{
    /// <summary>Writes the 256-byte table <c>x -> B(AES(A(x) ^ u)) ^ v</c> into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">A matrix is not invertible or the destination is not 256 bytes.</exception>
    internal static void Build(BinaryMatrix8 a, byte u, BinaryMatrix8 b, byte v, Span<byte> destination)
    {
        if (destination.Length != 256)
        {
            throw new ArgumentException("The destination must have 256 bytes.", nameof(destination));
        }

        if (!a.IsInvertible || !b.IsInvertible)
        {
            throw new ArgumentException("Both matrices must be invertible over GF(2).");
        }

        var aes = AesSBox.Table;
        for (var x = 0; x < 256; x++)
        {
            destination[x] = (byte)(b.Apply(aes[a.Apply((byte)x) ^ u]) ^ v);
        }
    }
}
