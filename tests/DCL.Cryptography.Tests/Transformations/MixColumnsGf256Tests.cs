using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class MixColumnsGf256Tests
{
    private static byte[][] InvertibleMatrices() =>
    [
        TestProfiles.AesMixColumns,
        TestProfiles.AesInvMixColumns,
        Configurations.RowSwapMatrix,
        Configurations.UpperTriangularMatrix,
        Oracles.RandomInvertibleMatrix(1),
        Oracles.RandomInvertibleMatrix(2),
        Oracles.RandomInvertibleMatrix(3),
        [2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 5, 0, 0, 0, 0, 7], // diagonal, non-identity
    ];

    [Theory]
    [InlineData("db135345", "8e4da1bc")]
    [InlineData("f20a225c", "9fdc589d")]
    [InlineData("01010101", "01010101")]
    [InlineData("c6c6c6c6", "c6c6c6c6")]
    [InlineData("d4d4d4d5", "d5d5d7d6")]
    [InlineData("2d26314c", "4d7ebdf8")]
    public void AES_MixColumns_reference_columns_from_FIPS_197_and_the_literature(string input, string expected)
    {
        var t = new MixColumnsGf256Transformation(TestProfiles.AesMixColumns);
        var state = new byte[16];
        Convert.FromHexString(input).CopyTo(state, 0);
        Convert.FromHexString(input).CopyTo(state, 4); // columns are independent: the same result must appear in column 1
        t.Forward(state);
        Assert.Equal(expected, Convert.ToHexString(state[..4]).ToLowerInvariant());
        Assert.Equal(expected, Convert.ToHexString(state[4..8]).ToLowerInvariant());
        Assert.All(state[8..], b => Assert.Equal(0, b));
        t.Inverse(state);
        Assert.Equal(input, Convert.ToHexString(state[..4]).ToLowerInvariant());
    }

    [Fact]
    public void Matrix_times_inverse_and_inverse_times_matrix_are_the_identity()
    {
        foreach (var m in InvertibleMatrices())
        {
            var inverse = new byte[16];
            Assert.True(Gf256.TryInvert4x4(m, inverse));
            Assert.Equal(Oracles.IdentityMatrix, Oracles.MatMul(m, inverse));
            Assert.Equal(Oracles.IdentityMatrix, Oracles.MatMul(inverse, m));
        }
    }

    [Fact]
    public void The_AES_matrix_and_its_published_inverse_are_each_others_inverse()
    {
        Assert.Equal(Oracles.IdentityMatrix, Oracles.MatMul(TestProfiles.AesMixColumns, TestProfiles.AesInvMixColumns));
        var inverse = new byte[16];
        Assert.True(Gf256.TryInvert4x4(TestProfiles.AesMixColumns, inverse));
        Assert.Equal(TestProfiles.AesInvMixColumns, inverse);
    }

    [Fact]
    public void Forward_and_inverse_match_the_oracle_on_basis_states_and_random_states()
    {
        var random = new Random(4242);
        foreach (var m in InvertibleMatrices())
        {
            var inverse = new byte[16];
            Assert.True(Gf256.TryInvert4x4(m, inverse));
            var t = new MixColumnsGf256Transformation(m);

            var states = new List<byte[]>();
            for (var position = 0; position < 16; position++)
            {
                var basis = new byte[16];
                basis[position] = 1;
                states.Add(basis);
            }

            for (var i = 0; i < 300; i++)
            {
                var s = new byte[16];
                random.NextBytes(s);
                states.Add(s);
            }

            foreach (var input in states)
            {
                var f = (byte[])input.Clone();
                t.Forward(f);
                Assert.Equal(Oracles.Mix(m, input), f);
                t.Inverse(f);
                Assert.Equal(input, f);

                var g = (byte[])input.Clone();
                t.Inverse(g);
                Assert.Equal(Oracles.Mix(inverse, input), g);
                t.Forward(g);
                Assert.Equal(input, g);
            }
        }
    }

    [Fact]
    public void A_basis_state_produces_the_matching_matrix_column()
    {
        var m = Oracles.RandomInvertibleMatrix(9);
        var t = new MixColumnsGf256Transformation(m);
        for (var k = 0; k < 4; k++)
        {
            var s = new byte[16];
            s[k] = 1; // column 0, row k
            t.Forward(s);
            for (var r = 0; r < 4; r++)
            {
                Assert.Equal(m[(4 * r) + k], s[r]);
            }

            Assert.All(s[4..], b => Assert.Equal(0, b));
        }
    }

    [Fact]
    public void Columns_are_independent()
    {
        var t = new MixColumnsGf256Transformation(TestProfiles.AesMixColumns);
        var s = new byte[16];
        s[9] = 0x77; // only column 2 is non-zero
        t.Forward(s);
        Assert.All(s[..8], b => Assert.Equal(0, b));
        Assert.All(s[12..], b => Assert.Equal(0, b));
        Assert.Contains(s[8..12], b => b != 0);
    }

    [Fact]
    public void Singular_and_identity_matrices_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation(new byte[16]));
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation(Enumerable.Repeat((byte)1, 16).ToArray()));
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation([1, 2, 3, 4, 2, 4, 6, 8, 0, 0, 1, 0, 0, 0, 0, 1])); // row 2 = 2 * row 1
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]));
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation(TestProfiles.IdentityMatrix()));
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation(new byte[15]));
        Assert.Throws<ArgumentException>(() => new MixColumnsGf256Transformation(new byte[17]));
    }

    [Fact]
    public void Constructor_copies_the_matrix()
    {
        var m = (byte[])TestProfiles.AesMixColumns.Clone();
        var t = new MixColumnsGf256Transformation(m);
        Array.Clear(m);
        var s = new byte[16];
        s[0] = 1;
        t.Forward(s);
        Assert.Equal(2, s[0]);
    }

    [Fact]
    public void Invertibility_is_not_diffusion_quality()
    {
        // A diagonal matrix is invertible, so it is accepted, yet it never mixes bytes of a column: byte 0 does not influence bytes 1..3.
        var t = new MixColumnsGf256Transformation([2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 5, 0, 0, 0, 0, 7]);
        var s = new byte[16];
        s[0] = 1;
        t.Forward(s);
        Assert.Equal(2, s[0]);
        Assert.All(s[1..], b => Assert.Equal(0, b));
    }

    [Fact]
    public void Wrong_state_length_is_rejected_without_modifying_the_state()
    {
        var t = new MixColumnsGf256Transformation(TestProfiles.AesMixColumns);
        foreach (var length in new[] { 0, 4, 15, 17 })
        {
            var s = Enumerable.Repeat((byte)0x99, length).ToArray();
            Assert.Throws<ArgumentException>(() => t.Forward(s));
            Assert.Throws<ArgumentException>(() => t.Inverse(s));
            Assert.All(s, b => Assert.Equal(0x99, b));
        }
    }
}
