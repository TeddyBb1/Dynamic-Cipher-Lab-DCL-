using DCL.Cryptography.Analysis;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Tests.Transformations;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class Gf256MatrixTests
{
    [Fact]
    public void Field_polynomial_is_0x11B_and_matches_the_FIPS_197_worked_example()
    {
        Assert.Equal(0x11B, Gf256.Polynomial);
        Assert.Equal(0xC1, Gf256.Multiply(0x57, 0x83)); // FIPS-197 section 4.2
        Assert.Equal(0xC1, M05Reference.Mul(0x57, 0x83));
        Assert.Equal(1, Gf256.Multiply(0x53, 0xCA)); // 0x53 and 0xCA are inverses in the AES field
    }

    [Fact]
    public void Rank_of_basic_matrices()
    {
        Assert.Equal(4, Gf256Matrix.Rank(M05Reference.Identity, 4, 4));
        Assert.Equal(0, Gf256Matrix.Rank(new byte[16], 4, 4));
        Assert.Equal(4, Gf256Matrix.Rank(M05Reference.AesMixColumns, 4, 4));
        byte[] dependent = [1, 2, 3, 4, 2, 4, 6, 8, 0, 1, 0, 0, 5, 5, 5, 5];
        // row 2 = 2 * row 1 in the field (2*1=2, 2*2=4, 2*3=6, 2*4=8), so the rank is at most 3.
        Assert.Equal(3, Gf256Matrix.Rank(dependent, 4, 4));
        Assert.Equal(2, Gf256Matrix.Rank(new byte[] { 1, 2, 3, 4, 5, 6 }, 2, 3));
        Assert.Equal(1, Gf256Matrix.Rank(new byte[] { 1, 2, 2, 4, 3, 6 }, 3, 2)); // rows 2 and 3 are multiples of row 1
    }

    [Fact]
    public void Rank_equals_four_exactly_when_the_reference_determinant_is_non_zero_for_random_matrices()
    {
        var random = new Random(5);
        var m = new byte[16];
        for (var i = 0; i < 2_000; i++)
        {
            random.NextBytes(m);
            if (i % 3 == 0)
            {
                // force a dependency: row 3 = row 0 + row 1 (combination over GF(2^8))
                for (var c = 0; c < 4; c++)
                {
                    m[12 + c] = (byte)(m[c] ^ M05Reference.Mul(7, m[4 + c]));
                }
            }

            var rank = Gf256Matrix.Rank(m, 4, 4);
            Assert.Equal(M05Reference.Det(m, 4) != 0, rank == 4);
            Assert.Equal(M05Reference.Det(m, 4), Gf256Matrix.Determinant(m, 4)); // Laplace versus elimination
        }
    }

    [Fact]
    public void Determinants_of_known_matrices()
    {
        Assert.Equal(1, Gf256Matrix.Determinant(M05Reference.Identity, 4));
        Assert.Equal(7, Gf256Matrix.Determinant(new byte[] { 2, 3, 1, 2 }, 2)); // 2*2 + 3*1 = 4 xor 3
        Assert.Equal(0, Gf256Matrix.Determinant(new byte[] { 1, 2, 1, 2 }, 2));
        Assert.Equal(9, Gf256Matrix.Determinant(new byte[] { 9 }, 1));
        Assert.NotEqual(0, Gf256Matrix.Determinant(M05Reference.AesMixColumns, 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => Gf256Matrix.Determinant(new byte[49], 7));
        Assert.Throws<ArgumentException>(() => Gf256Matrix.Determinant(new byte[8], 3));
    }

    [Fact]
    public void Submatrix_extraction_keeps_the_requested_order_and_rejects_bad_indices()
    {
        byte[] m = Enumerable.Range(0, 16).Select(i => (byte)(10 + i)).ToArray(); // m[r,c] = 10 + 4r + c
        Assert.Equal(new byte[] { 22, 24, 18, 20 }, Gf256Matrix.Submatrix(m, 4, 4, [3, 2], [0, 2]));
        Assert.Equal(new byte[] { 19, 21, 11, 13 }, Gf256Matrix.Submatrix(m, 4, 4, [2, 0], [1, 3]));
        Assert.Throws<ArgumentOutOfRangeException>(() => Gf256Matrix.Submatrix(m, 4, 4, [4], [0]));
        Assert.Throws<ArgumentOutOfRangeException>(() => Gf256Matrix.Submatrix(m, 4, 4, [0], [4]));
    }

    [Fact]
    public void Kernel_vectors_are_non_zero_annihilated_and_absent_for_independent_columns()
    {
        var random = new Random(9);
        for (var i = 0; i < 300; i++)
        {
            var a = new byte[3 * 4];
            random.NextBytes(a);
            var v = Gf256Matrix.KernelVector(a, 3, 4); // 3 equations, 4 unknowns: always a kernel
            Assert.NotNull(v);
            Assert.Contains(v, b => b != 0);
            Assert.All(Gf256Matrix.Multiply(a, 3, 4, v), b => Assert.Equal(0, b));
        }

        Assert.Null(Gf256Matrix.KernelVector(M05Reference.AesMixColumns, 4, 4));
        var singular = new byte[] { 1, 2, 3, 4, 2, 4, 6, 8, 0, 1, 0, 0, 5, 5, 5, 5 };
        var k = Gf256Matrix.KernelVector(singular, 4, 4)!;
        Assert.Contains(k, b => b != 0);
        Assert.All(Gf256Matrix.Multiply(singular, 4, 4, k), b => Assert.Equal(0, b));
    }

    [Fact]
    public void Shape_errors_and_transpose()
    {
        Assert.Throws<ArgumentException>(() => Gf256Matrix.Rank(new byte[15], 4, 4));
        Assert.Throws<ArgumentException>(() => Gf256Matrix.Rank(new byte[65536], 65537, 65536)); // the size product must not wrap (security review L-2)
        Assert.Throws<ArgumentException>(() => Gf256Matrix.Multiply(new byte[16], 4, 4, new byte[3]));
        Assert.Equal(M05Reference.Transpose(M05Reference.AesMixColumns), Gf256Matrix.Transpose(M05Reference.AesMixColumns, 4, 4));
        Assert.Equal(new byte[] { 1, 4, 2, 5, 3, 6 }, Gf256Matrix.Transpose(new byte[] { 1, 2, 3, 4, 5, 6 }, 2, 3));
    }
}
