using DCL.Cryptography.Analysis;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Tests.Analysis;

namespace DCL.Cryptography.Tests.Generation;

public sealed class AffineSBoxBuilderTests
{
    private static readonly byte[] IdentityRows = [1, 2, 4, 8, 16, 32, 64, 128];
    private static readonly byte[] RowsInvA = [0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F, 0xFF]; // lower triangular, invertible
    private static readonly byte[] RowsInvB = [0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8]; // AES affine matrix, invertible

    private static byte[] Build(byte[] a, byte u, byte[] b, byte v)
    {
        var table = new byte[256];
        AffineSBoxBuilder.Build(BinaryMatrix8.FromRows(a), u, BinaryMatrix8.FromRows(b), v, table);
        return table;
    }

    [Fact]
    public void Identity_matrices_and_zero_translations_give_exactly_the_AES_table()
    {
        Assert.Equal(AesSBox.Table.ToArray(), Build(IdentityRows, 0, IdentityRows, 0));
    }

    [Fact]
    public void Input_translation_u_is_xored_before_the_AES_lookup()
    {
        var t = Build(IdentityRows, 0x5A, IdentityRows, 0);
        for (var x = 0; x < 256; x++)
        {
            Assert.Equal(AesSBox.Table[x ^ 0x5A], t[x]);
        }
    }

    [Fact]
    public void Output_translation_v_is_xored_after_the_AES_lookup()
    {
        var t = Build(IdentityRows, 0, IdentityRows, 0xC3);
        for (var x = 0; x < 256; x++)
        {
            Assert.Equal(AesSBox.Table[x] ^ 0xC3, t[x]);
        }
    }

    [Fact]
    public void Matrix_A_acts_on_the_input_and_matrix_B_on_the_output_before_v()
    {
        var onlyA = Build(RowsInvA, 0, IdentityRows, 0);
        var onlyB = Build(IdentityRows, 0, RowsInvB, 0);
        for (var x = 0; x < 256; x++)
        {
            Assert.Equal(AesSBox.Table[NaiveSBoxReference.Apply(RowsInvA, (byte)x)], onlyA[x]);
            Assert.Equal(NaiveSBoxReference.Apply(RowsInvB, AesSBox.Table[x]), onlyB[x]);
        }

        Assert.NotEqual(onlyA, onlyB);
    }

    [Fact]
    public void The_full_construction_matches_the_separately_written_formula_and_swapping_roles_changes_the_table()
    {
        var table = Build(RowsInvA, 0x21, RowsInvB, 0x9E);

        Assert.Equal(NaiveSBoxReference.Affine(RowsInvA, 0x21, RowsInvB, 0x9E), table);
        Assert.NotEqual(table, Build(RowsInvB, 0x21, RowsInvA, 0x9E)); // swapped A and B
        Assert.NotEqual(table, Build(RowsInvA, 0x9E, RowsInvB, 0x21)); // swapped u and v
        // Translation placed after the matrix instead of before: B(AES(A(x))) ^ ... differs.
        var wrongPlacement = new byte[256];
        for (var x = 0; x < 256; x++)
        {
            wrongPlacement[x] = (byte)(NaiveSBoxReference.Apply(RowsInvB, AesSBox.Table[NaiveSBoxReference.Apply(RowsInvA, (byte)(x ^ 0x21))]) ^ 0x9E);
        }

        Assert.NotEqual(table, wrongPlacement);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Affine_variants_are_bijective_with_AES_differential_nonlinearity_and_degree_properties(int variant)
    {
        byte[][] aRows = [IdentityRows, RowsInvA, RowsInvB, [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01]];
        byte[][] bRows = [RowsInvB, IdentityRows, RowsInvA, [0x01, 0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0]];
        var table = Build(aRows[variant], (byte)(0x11 * variant), bRows[variant], (byte)(0x37 + variant));

        var m = SBoxAnalyzer.Analyze(table);
        Assert.True(m.Bijective);
        Assert.Equal(4, m.DifferentialUniformity);
        Assert.Equal(112, m.Nonlinearity);
        Assert.Equal(7, m.AlgebraicDegree);
        Assert.Equal(4, NaiveSBoxReference.DifferentialUniformity(table));
    }

    [Fact]
    public void Different_affine_parameters_can_give_the_same_table()
    {
        // AES = Aff(Inv(x)) and Inv(c*x) = c^-1 * Inv(x), so S(x) = Aff(c * Aff^-1(S(c*x))). The map G(y) = Aff(c * Aff^-1(y)) is affine, G(y) = B(y) ^ v.
        // Hence the pair (A = multiplication by c, B, v) with A != identity reproduces the AES table exactly.
        const int c = 2;
        var aes = AesSBox.Table.ToArray();
        var aff = new byte[256]; // Aff(i) recovered as AES[Inv(i)] is avoided: build Aff from its definition instead.
        for (var i = 0; i < 256; i++)
        {
            var r = 0x63;
            for (var k = 0; k < 5; k++)
            {
                r ^= ((i << k) | (i >> (8 - k))) & 0xFF;
            }

            aff[i] = (byte)r;
        }

        var affInverse = new byte[256];
        for (var i = 0; i < 256; i++)
        {
            affInverse[aff[i]] = (byte)i;
        }

        byte G(int y) => aff[NaiveSBoxReference.Multiply(c, affInverse[y])];
        var v = G(0);
        var columns = Enumerable.Range(0, 8).Select(j => G(1 << j) ^ v).ToArray();
        var bRows = new byte[8];
        var aRows = new byte[8];
        for (var i = 0; i < 8; i++)
        {
            for (var j = 0; j < 8; j++)
            {
                bRows[i] |= (byte)(((columns[j] >> i) & 1) << j);
                aRows[i] |= (byte)(((NaiveSBoxReference.Multiply(c, 1 << j) >> i) & 1) << j);
            }
        }

        Assert.NotEqual(IdentityRows, aRows);
        Assert.True(BinaryMatrix8.FromRows(aRows).IsInvertible);
        Assert.True(BinaryMatrix8.FromRows(bRows).IsInvertible);
        Assert.Equal(aes, Build(aRows, 0, bRows, v));
    }

    [Fact]
    public void Singular_matrices_and_wrong_destination_length_are_rejected()
    {
        var singular = BinaryMatrix8.FromRows([1, 2, 4, 8, 16, 32, 64, 64]);
        var ok = BinaryMatrix8.Identity;
        Assert.Throws<ArgumentException>(() => AffineSBoxBuilder.Build(singular, 0, ok, 0, new byte[256]));
        Assert.Throws<ArgumentException>(() => AffineSBoxBuilder.Build(ok, 0, singular, 0, new byte[256]));
        Assert.Throws<ArgumentException>(() => AffineSBoxBuilder.Build(ok, 0, ok, 0, new byte[255]));
    }
}
