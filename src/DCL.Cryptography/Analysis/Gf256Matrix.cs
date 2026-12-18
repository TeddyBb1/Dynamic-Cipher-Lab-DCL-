using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Analysis;

/// <summary>
/// Exact linear algebra over GF(2^8) (polynomial 0x11B) for small rectangular matrices stored row-major in byte arrays. Research code: it is not used by
/// encryption, decryption, decoding or validation. Stateless and thread-safe.
/// </summary>
internal static class Gf256Matrix
{
    /// <summary>Largest square size handled by <see cref="Determinant"/> (Laplace expansion).</summary>
    internal const int MaxDeterminantSize = 6;

    /// <summary>Gets the rank of the <paramref name="rows"/> x <paramref name="cols"/> matrix by Gaussian elimination on a copy.</summary>
    internal static int Rank(ReadOnlySpan<byte> matrix, int rows, int cols)
    {
        RequireShape(matrix, rows, cols);
        var a = matrix.ToArray();
        return Eliminate(a, rows, cols, null);
    }

    /// <summary>Extracts the submatrix with the given row and column indices (in the given order), row-major.</summary>
    internal static byte[] Submatrix(ReadOnlySpan<byte> matrix, int rows, int cols, ReadOnlySpan<int> rowIndices, ReadOnlySpan<int> colIndices)
    {
        RequireShape(matrix, rows, cols);
        var result = new byte[checked(rowIndices.Length * colIndices.Length)];
        for (var i = 0; i < rowIndices.Length; i++)
        {
            if ((uint)rowIndices[i] >= (uint)rows)
            {
                throw new ArgumentOutOfRangeException(nameof(rowIndices));
            }

            for (var j = 0; j < colIndices.Length; j++)
            {
                if ((uint)colIndices[j] >= (uint)cols)
                {
                    throw new ArgumentOutOfRangeException(nameof(colIndices));
                }

                result[(i * colIndices.Length) + j] = matrix[(rowIndices[i] * cols) + colIndices[j]];
            }
        }

        return result;
    }

    /// <summary>
    /// The determinant of an <paramref name="n"/> x <paramref name="n"/> matrix by Laplace expansion along the first row (characteristic 2: every sign is +).
    /// Deliberately independent of elimination so that it can cross-check <see cref="Rank"/>.
    /// </summary>
    internal static byte Determinant(ReadOnlySpan<byte> matrix, int n)
    {
        if (n < 1 || n > MaxDeterminantSize)
        {
            throw new ArgumentOutOfRangeException(nameof(n));
        }

        RequireShape(matrix, n, n);
        return Laplace(matrix, n);
    }

    /// <summary>Returns a non-zero vector <c>v</c> with <c>matrix * v = 0</c>, or <see langword="null"/> if the columns are linearly independent (rank equals <paramref name="cols"/>).</summary>
    internal static byte[]? KernelVector(ReadOnlySpan<byte> matrix, int rows, int cols)
    {
        RequireShape(matrix, rows, cols);
        var a = matrix.ToArray();
        var pivotColumns = new int[Math.Min(rows, cols)];
        var rank = Eliminate(a, rows, cols, pivotColumns);
        if (rank == cols)
        {
            return null;
        }

        var isPivot = new bool[cols];
        for (var r = 0; r < rank; r++)
        {
            isPivot[pivotColumns[r]] = true;
        }

        var free = Array.IndexOf(isPivot, false);
        var v = new byte[cols];
        v[free] = 1;
        // Reduced row echelon form: row r has a 1 at its pivot column; pivot variable = -(coefficient of the free column) = coefficient (characteristic 2).
        for (var r = 0; r < rank; r++)
        {
            v[pivotColumns[r]] = a[(r * cols) + free];
        }

        return v;
    }

    /// <summary>Multiplies a rows x cols matrix by a column vector.</summary>
    internal static byte[] Multiply(ReadOnlySpan<byte> matrix, int rows, int cols, ReadOnlySpan<byte> vector)
    {
        RequireShape(matrix, rows, cols);
        if (vector.Length != cols)
        {
            throw new ArgumentException("The vector length must equal the number of columns.", nameof(vector));
        }

        var result = new byte[rows];
        for (var r = 0; r < rows; r++)
        {
            byte acc = 0;
            for (var c = 0; c < cols; c++)
            {
                acc ^= Gf256.Multiply(matrix[(r * cols) + c], vector[c]);
            }

            result[r] = acc;
        }

        return result;
    }

    /// <summary>Transposes a rows x cols matrix.</summary>
    internal static byte[] Transpose(ReadOnlySpan<byte> matrix, int rows, int cols)
    {
        RequireShape(matrix, rows, cols);
        var t = new byte[matrix.Length];
        for (var r = 0; r < rows; r++)
        {
            for (var c = 0; c < cols; c++)
            {
                t[(c * rows) + r] = matrix[(r * cols) + c];
            }
        }

        return t;
    }

    /// <summary>Reduced row echelon form in place; returns the rank and (optionally) the pivot columns in row order.</summary>
    private static int Eliminate(byte[] a, int rows, int cols, int[]? pivotColumns)
    {
        var rank = 0;
        for (var col = 0; col < cols && rank < rows; col++)
        {
            var pivot = -1;
            for (var r = rank; r < rows; r++)
            {
                if (a[(r * cols) + col] != 0)
                {
                    pivot = r;
                    break;
                }
            }

            if (pivot < 0)
            {
                continue;
            }

            if (pivot != rank)
            {
                for (var c = 0; c < cols; c++)
                {
                    (a[(pivot * cols) + c], a[(rank * cols) + c]) = (a[(rank * cols) + c], a[(pivot * cols) + c]);
                }
            }

            var scale = Gf256.Inverse(a[(rank * cols) + col]);
            for (var c = 0; c < cols; c++)
            {
                a[(rank * cols) + c] = Gf256.Multiply(a[(rank * cols) + c], scale);
            }

            for (var r = 0; r < rows; r++)
            {
                if (r == rank)
                {
                    continue;
                }

                var factor = a[(r * cols) + col];
                if (factor == 0)
                {
                    continue;
                }

                for (var c = 0; c < cols; c++)
                {
                    a[(r * cols) + c] ^= Gf256.Multiply(factor, a[(rank * cols) + c]);
                }
            }

            if (pivotColumns is not null)
            {
                pivotColumns[rank] = col;
            }

            rank++;
        }

        return rank;
    }

    private static byte Laplace(ReadOnlySpan<byte> m, int n)
    {
        if (n == 1)
        {
            return m[0];
        }

        byte det = 0;
        var minor = new byte[(n - 1) * (n - 1)];
        for (var skip = 0; skip < n; skip++)
        {
            var entry = m[skip];
            if (entry == 0)
            {
                continue;
            }

            var k = 0;
            for (var r = 1; r < n; r++)
            {
                for (var c = 0; c < n; c++)
                {
                    if (c != skip)
                    {
                        minor[k++] = m[(r * n) + c];
                    }
                }
            }

            det ^= Gf256.Multiply(entry, Laplace(minor, n - 1));
        }

        return det;
    }

    private static void RequireShape(ReadOnlySpan<byte> matrix, int rows, int cols)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(rows);
        ArgumentOutOfRangeException.ThrowIfNegative(cols);
        if (matrix.Length != (long)rows * cols)
        {
            throw new ArgumentException("The matrix length must equal rows * cols.", nameof(matrix));
        }
    }
}
