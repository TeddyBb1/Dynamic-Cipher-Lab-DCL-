namespace DCL.Cryptography.Mathematics;

/// <summary>Arithmetic in GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1 (0x11B, as in FIPS-197), and 4x4 matrix inversion over that field.</summary>
internal static class Gf256
{
    /// <summary>The reduction polynomial including the x^8 term.</summary>
    internal const int Polynomial = 0x11B;

    /// <summary>Multiplies two field elements (shift-and-add).</summary>
    /// <param name="a">The first factor.</param>
    /// <param name="b">The second factor.</param>
    /// <returns>The product in GF(2^8).</returns>
    internal static byte Multiply(byte a, byte b)
    {
        var x = (int)a;
        var y = (int)b;
        var product = 0;
        while (y != 0)
        {
            if ((y & 1) != 0)
            {
                product ^= x;
            }

            x <<= 1;
            if ((x & 0x100) != 0)
            {
                x ^= Polynomial;
            }

            y >>= 1;
        }

        return (byte)product;
    }

    /// <summary>Returns the multiplicative inverse <c>a^254</c>.</summary>
    /// <param name="a">A non-zero field element.</param>
    /// <returns>The element <c>b</c> with <c>a·b = 1</c>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="a"/> is zero.</exception>
    internal static byte Inverse(byte a)
    {
        if (a == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(a), "Zero has no multiplicative inverse.");
        }

        // a^254 by square-and-multiply: 254 = 0b11111110.
        var result = (byte)1;
        var power = a;
        for (var exponent = 254; exponent != 0; exponent >>= 1)
        {
            if ((exponent & 1) != 0)
            {
                result = Multiply(result, power);
            }

            power = Multiply(power, power);
        }

        return result;
    }

    /// <summary>Inverts a 4x4 matrix over GF(2^8) by Gauss-Jordan elimination.</summary>
    /// <param name="matrix">The matrix, 16 bytes, row-major.</param>
    /// <param name="inverse">Receives the inverse, 16 bytes, row-major. Its content is unspecified if the method returns <see langword="false"/>.</param>
    /// <returns><see langword="false"/> if the matrix is singular.</returns>
    /// <exception cref="ArgumentException">A span does not have 16 bytes.</exception>
    internal static bool TryInvert4x4(ReadOnlySpan<byte> matrix, Span<byte> inverse)
    {
        const int n = 4;
        if (matrix.Length != n * n)
        {
            throw new ArgumentException("The matrix must have 16 bytes.", nameof(matrix));
        }

        if (inverse.Length != n * n)
        {
            throw new ArgumentException("The inverse buffer must have 16 bytes.", nameof(inverse));
        }

        Span<byte> a = stackalloc byte[n * n];
        matrix.CopyTo(a);
        inverse.Clear();
        for (var i = 0; i < n; i++)
        {
            inverse[(n * i) + i] = 1;
        }

        for (var col = 0; col < n; col++)
        {
            var pivot = -1;
            for (var row = col; row < n; row++)
            {
                if (a[(n * row) + col] != 0)
                {
                    pivot = row;
                    break;
                }
            }

            if (pivot < 0)
            {
                return false;
            }

            if (pivot != col)
            {
                SwapRows(a, pivot, col);
                SwapRows(inverse, pivot, col);
            }

            var scale = Inverse(a[(n * col) + col]);
            ScaleRow(a, col, scale);
            ScaleRow(inverse, col, scale);

            for (var row = 0; row < n; row++)
            {
                if (row == col)
                {
                    continue;
                }

                var factor = a[(n * row) + col];
                if (factor != 0)
                {
                    AddScaledRow(a, row, col, factor);
                    AddScaledRow(inverse, row, col, factor);
                }
            }
        }

        return true;
    }

    private static void SwapRows(Span<byte> m, int r1, int r2)
    {
        for (var c = 0; c < 4; c++)
        {
            (m[(4 * r1) + c], m[(4 * r2) + c]) = (m[(4 * r2) + c], m[(4 * r1) + c]);
        }
    }

    private static void ScaleRow(Span<byte> m, int row, byte factor)
    {
        for (var c = 0; c < 4; c++)
        {
            m[(4 * row) + c] = Multiply(m[(4 * row) + c], factor);
        }
    }

    private static void AddScaledRow(Span<byte> m, int target, int source, byte factor)
    {
        for (var c = 0; c < 4; c++)
        {
            m[(4 * target) + c] ^= Multiply(m[(4 * source) + c], factor);
        }
    }
}
