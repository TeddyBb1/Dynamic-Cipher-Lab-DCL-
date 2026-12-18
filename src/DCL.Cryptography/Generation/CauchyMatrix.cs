using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Generation;

/// <summary>
/// The Cauchy construction of generator version 3 (see GENERATOR_V3_SPECIFICATION.md, sections 4 and 5). Eight pairwise distinct field elements are selected by a
/// partial forward Fisher-Yates shuffle of 0..255; the matrix is <c>M[i,j] = 1 / (x[i] XOR y[j])</c>. All square submatrices of such a matrix are non-singular
/// (Cauchy), so the matrix is MDS without any rejection. The byte-consumption order is frozen.
/// </summary>
internal static class CauchyMatrix
{
    /// <summary>Number of selected field elements: four row parameters followed by four column parameters.</summary>
    internal const int ParameterCount = 8;

    /// <summary>Matrix size in bytes (4 x 4, row-major).</summary>
    internal const int MatrixBytes = 16;

    /// <summary>
    /// Draws the eight parameters: <c>pool = [0..255]</c>; for <c>i</c> = 0..7, <c>j = i + Sample(256 - i)</c> and <c>swap(pool[i], pool[j])</c>. The result is <c>pool[0..7]</c>
    /// (x = first four, y = last four). Zero is a valid parameter.
    /// </summary>
    internal static void DrawParameters(IByteSource source, Span<byte> parameters)
    {
        if (parameters.Length != ParameterCount)
        {
            throw new ArgumentException("The destination must have 8 bytes.", nameof(parameters));
        }

        Span<byte> pool = stackalloc byte[256];
        for (var i = 0; i < 256; i++)
        {
            pool[i] = (byte)i;
        }

        for (var i = 0; i < ParameterCount; i++)
        {
            var j = i + BoundedSampler.Sample(source, 256 - i);
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        pool[..ParameterCount].CopyTo(parameters);
    }

    /// <summary>Builds the row-major matrix <c>M[i,j] = Inverse(x[i] XOR y[j])</c> from eight parameters (x = first four, y = last four).</summary>
    /// <exception cref="ArgumentException">The lengths are wrong or the eight parameters are not pairwise distinct (a denominator would be zero or the Cauchy property would fail).</exception>
    internal static void Build(ReadOnlySpan<byte> parameters, Span<byte> matrix)
    {
        if (parameters.Length != ParameterCount)
        {
            throw new ArgumentException("There must be exactly 8 parameters.", nameof(parameters));
        }

        if (matrix.Length != MatrixBytes)
        {
            throw new ArgumentException("The destination must have 16 bytes.", nameof(matrix));
        }

        for (var a = 0; a < ParameterCount; a++)
        {
            for (var b = a + 1; b < ParameterCount; b++)
            {
                if (parameters[a] == parameters[b])
                {
                    throw new ArgumentException("The eight parameters must be pairwise distinct.", nameof(parameters));
                }
            }
        }

        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                matrix[(4 * i) + j] = Gf256.Inverse((byte)(parameters[i] ^ parameters[4 + j]));
            }
        }
    }

    /// <summary>Step D of generator version 3: draws the eight parameters and builds the matrix. No other bytes are consumed.</summary>
    internal static void Draw(IByteSource source, Span<byte> matrix)
    {
        Span<byte> parameters = stackalloc byte[ParameterCount];
        DrawParameters(source, parameters);
        Build(parameters, matrix);
    }
}
