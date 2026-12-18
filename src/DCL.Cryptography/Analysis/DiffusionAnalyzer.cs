using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Analysis;

/// <summary>An exact branch number with a witness: <c>InputWitness</c> is a non-zero vector <c>x</c> with <c>weight(x) + weight(M x) == Value</c>.</summary>
/// <param name="Value">The branch number.</param>
/// <param name="InputWitness">The vector <c>x</c> (four bytes).</param>
/// <param name="OutputWitness">The vector <c>M x</c> (four bytes) for the analysed matrix.</param>
/// <param name="InputSupport">The input support <c>I</c> as a bit mask (bit k = byte k) of the minimising pair.</param>
/// <param name="OutputSupport">The allowed output support <c>J</c> as a bit mask of the minimising pair.</param>
internal sealed record BranchNumberResult(int Value, byte[] InputWitness, byte[] OutputWitness, int InputSupport, int OutputSupport);

/// <summary>
/// Exact diffusion analysis of a 4x4 matrix over GF(2^8): MDS classification by all 69 square submatrices and the differential and linear branch numbers by the
/// support-rank criterion (see DIFFUSION_ANALYSIS.md). No vector enumeration. Research code, separate from encryption, decoding and validation. Stateless and thread-safe.
/// </summary>
internal static class DiffusionAnalyzer
{
    /// <summary>The matrix size in bytes.</summary>
    internal const int MatrixBytes = 16;

    /// <summary>The maximum branch number of a 4x4 matrix.</summary>
    internal const int MaxBranchNumber = 5;

    /// <summary>The number of square submatrices of a 4x4 matrix: 16 + 36 + 16 + 1.</summary>
    internal const int SquareSubmatrixCount = 69;

    /// <summary>Gets the byte weight (number of non-zero bytes).</summary>
    internal static int ByteWeight(ReadOnlySpan<byte> vector)
    {
        var weight = 0;
        foreach (var b in vector)
        {
            if (b != 0)
            {
                weight++;
            }
        }

        return weight;
    }

    /// <summary>Enumerates all 69 (row set, column set) pairs of equal size 1 to 4 as index arrays.</summary>
    internal static IEnumerable<(int[] Rows, int[] Cols)> SquareSubmatrixIndices()
    {
        for (var rm = 1; rm < 16; rm++)
        {
            for (var cm = 1; cm < 16; cm++)
            {
                if (int.PopCount(rm) == int.PopCount(cm))
                {
                    yield return (Indices(rm), Indices(cm));
                }
            }
        }
    }

    /// <summary>
    /// <see langword="true"/> iff all 69 square submatrices have a non-zero determinant (Laplace expansion), which characterises MDS matrices. Defined for singular matrices too (then <see langword="false"/>).
    /// </summary>
    /// <exception cref="ArgumentException">The matrix does not have 16 bytes.</exception>
    internal static bool IsMds(ReadOnlySpan<byte> matrix)
    {
        RequireMatrix(matrix);
        var checkedCount = 0;
        foreach (var (rows, cols) in SquareSubmatrixIndices())
        {
            checkedCount++;
            var sub = Gf256Matrix.Submatrix(matrix, 4, 4, rows, cols);
            if (Gf256Matrix.Determinant(sub, rows.Length) == 0)
            {
                return false;
            }
        }

        return checkedCount == SquareSubmatrixCount;
    }

    /// <summary>Differential branch number <c>min over x != 0 of wt(x) + wt(Mx)</c> with a witness.</summary>
    /// <exception cref="ArgumentException">The matrix does not have 16 bytes or is singular.</exception>
    internal static BranchNumberResult DifferentialBranchNumber(ReadOnlySpan<byte> matrix)
    {
        RequireMatrix(matrix);
        RequireInvertible(matrix);
        var m = matrix.ToArray();
        BranchNumberResult? best = null;
        for (var im = 1; im < 16; im++)
        {
            var inputIndices = Indices(im);
            for (var jm = 0; jm < 16; jm++)
            {
                var total = int.PopCount(im) + int.PopCount(jm);
                if (best is not null && total >= best.Value)
                {
                    continue;
                }

                // Rows of J^c, columns of I: a non-zero x supported in I with M x supported in J exists iff this submatrix has a non-trivial kernel.
                var complement = Indices(~jm & 15);
                var sub = Gf256Matrix.Submatrix(m, 4, 4, complement, inputIndices);
                var kernel = complement.Length == 0 ? UnitVector(inputIndices.Length) : Gf256Matrix.KernelVector(sub, complement.Length, inputIndices.Length);
                if (kernel is null)
                {
                    continue;
                }

                var x = new byte[4];
                for (var k = 0; k < inputIndices.Length; k++)
                {
                    x[inputIndices[k]] = kernel[k];
                }

                var y = Gf256Matrix.Multiply(m, 4, 4, x);
                var actual = ByteWeight(x) + ByteWeight(y);
                if (actual > total)
                {
                    throw new InvalidOperationException("Internal error: witness weight exceeds the support bound.");
                }

                // actual <= total always; the minimum over all pairs makes it equal at the optimum.
                best = new BranchNumberResult(actual, x, y, im, jm);
            }
        }

        return best ?? throw new InvalidOperationException("Internal error: no support pair found.");
    }

    /// <summary>Linear branch number: the differential branch number of the transpose (see DIFFUSION_ANALYSIS.md section 2). The witness refers to the transposed matrix.</summary>
    /// <exception cref="ArgumentException">The matrix does not have 16 bytes or is singular.</exception>
    internal static BranchNumberResult LinearBranchNumber(ReadOnlySpan<byte> matrix)
    {
        RequireMatrix(matrix);
        return DifferentialBranchNumber(Gf256Matrix.Transpose(matrix, 4, 4));
    }

    private static void RequireMatrix(ReadOnlySpan<byte> matrix)
    {
        if (matrix.Length != MatrixBytes)
        {
            throw new ArgumentException("The matrix must have 16 bytes.", nameof(matrix));
        }
    }

    private static void RequireInvertible(ReadOnlySpan<byte> matrix)
    {
        if (Gf256Matrix.Rank(matrix, 4, 4) != 4)
        {
            throw new ArgumentException("The matrix is singular; branch numbers are defined only for invertible matrices.", nameof(matrix));
        }
    }

    private static byte[] UnitVector(int length)
    {
        var v = new byte[length];
        v[0] = 1;
        return v;
    }

    private static int[] Indices(int mask)
    {
        var list = new List<int>(4);
        for (var k = 0; k < 4; k++)
        {
            if (((mask >> k) & 1) != 0)
            {
                list.Add(k);
            }
        }

        return [.. list];
    }
}
