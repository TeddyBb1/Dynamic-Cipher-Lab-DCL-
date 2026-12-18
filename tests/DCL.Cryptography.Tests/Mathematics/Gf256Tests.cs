using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Tests.Mathematics;

public sealed class Gf256Tests
{
    [Fact]
    public void G1_known_answer_from_fips_197()
    {
        Assert.Equal(0xC1, Gf256.Multiply(0x57, 0x83));
        Assert.Equal(0xAE, Gf256.Multiply(0x57, 0x02));
        Assert.Equal(0x47, Gf256.Multiply(0x57, 0x04));
        Assert.Equal(0x8E, Gf256.Multiply(0x57, 0x08));
        Assert.Equal(0x07, Gf256.Multiply(0x57, 0x10));
        Assert.Equal(0xFE, Gf256.Multiply(0x57, 0x13));
        Assert.Equal(0x11B, Gf256.Polynomial);
    }

    [Fact]
    public void G1_multiplication_is_commutative_and_has_identity_and_zero()
    {
        for (var a = 0; a < 256; a++)
        {
            Assert.Equal(a, Gf256.Multiply((byte)a, 1));
            Assert.Equal(0, Gf256.Multiply((byte)a, 0));
            for (var b = 0; b < 256; b++)
            {
                Assert.Equal(Gf256.Multiply((byte)a, (byte)b), Gf256.Multiply((byte)b, (byte)a));
            }
        }
    }

    [Fact]
    public void G1_multiplication_distributes_over_xor_on_samples()
    {
        var random = new Random(1);
        for (var i = 0; i < 5_000; i++)
        {
            var a = (byte)random.Next(256);
            var b = (byte)random.Next(256);
            var c = (byte)random.Next(256);
            Assert.Equal(
                Gf256.Multiply(a, (byte)(b ^ c)),
                (byte)(Gf256.Multiply(a, b) ^ Gf256.Multiply(a, c)));
        }
    }

    [Fact]
    public void G2_every_non_zero_element_has_an_inverse()
    {
        for (var a = 1; a < 256; a++)
        {
            Assert.Equal(1, Gf256.Multiply((byte)a, Gf256.Inverse((byte)a)));
        }
    }

    [Fact]
    public void G2_inverse_of_zero_throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Gf256.Inverse(0));
    }

    [Fact]
    public void G2_aes_sbox_generated_from_the_inverse_matches_known_entries()
    {
        var sbox = TestProfiles.AesSbox();
        Assert.Equal(0x63, sbox[0x00]);
        Assert.Equal(0x7C, sbox[0x01]);
        Assert.Equal(0xED, sbox[0x53]);
        Assert.Equal(0x16, sbox[0xFF]);
        Assert.Equal(256, sbox.Distinct().Count());
    }

    [Fact]
    public void G3_inverse_of_the_aes_mix_columns_matrix_is_the_inverse_mix_columns_matrix()
    {
        var inverse = new byte[16];
        Assert.True(Gf256.TryInvert4x4(TestProfiles.AesMixColumns, inverse));
        Assert.Equal(TestProfiles.AesInvMixColumns, inverse);
    }

    [Fact]
    public void G3_identity_inverts_to_itself_and_products_are_the_identity()
    {
        var inverse = new byte[16];
        Assert.True(Gf256.TryInvert4x4(TestProfiles.IdentityMatrix(), inverse));
        Assert.Equal(TestProfiles.IdentityMatrix(), inverse);

        Assert.True(Gf256.TryInvert4x4(TestProfiles.AesInvMixColumns, inverse));
        Assert.Equal(TestProfiles.AesMixColumns, inverse);
    }

    [Fact]
    public void G3_random_invertible_matrices_multiply_with_their_inverse_to_the_identity()
    {
        var random = new Random(7);
        var invertible = 0;
        for (var i = 0; i < 500; i++)
        {
            var m = new byte[16];
            random.NextBytes(m);
            var inv = new byte[16];
            if (!Gf256.TryInvert4x4(m, inv))
            {
                continue;
            }

            invertible++;
            Assert.Equal(TestProfiles.IdentityMatrix(), Multiply(m, inv));
            Assert.Equal(TestProfiles.IdentityMatrix(), Multiply(inv, m));
        }

        Assert.True(invertible > 400, "Most random matrices over GF(2^8) are invertible.");
    }

    [Fact]
    public void G3_singular_matrices_are_rejected()
    {
        var inverse = new byte[16];

        var zeroRow = TestProfiles.IdentityMatrix();
        zeroRow.AsSpan(4, 4).Clear();
        Assert.False(Gf256.TryInvert4x4(zeroRow, inverse));

        var equalRows = TestProfiles.IdentityMatrix();
        equalRows.AsSpan(0, 4).CopyTo(equalRows.AsSpan(4, 4));
        Assert.False(Gf256.TryInvert4x4(equalRows, inverse));

        Assert.False(Gf256.TryInvert4x4(new byte[16], inverse));

        var zeroColumn = TestProfiles.IdentityMatrix();
        zeroColumn[0] = 0;
        Assert.False(Gf256.TryInvert4x4(zeroColumn, inverse));
    }

    [Fact]
    public void G3_pivoting_handles_a_zero_on_the_diagonal()
    {
        byte[] permutationMatrix =
        [
            0, 1, 0, 0,
            1, 0, 0, 0,
            0, 0, 0, 1,
            0, 0, 1, 0,
        ];
        var inverse = new byte[16];
        Assert.True(Gf256.TryInvert4x4(permutationMatrix, inverse));
        Assert.Equal(permutationMatrix, inverse);
    }

    [Fact]
    public void G3_wrong_lengths_throw()
    {
        Assert.Throws<ArgumentException>(() => Gf256.TryInvert4x4(new byte[15], new byte[16]));
        Assert.Throws<ArgumentException>(() => Gf256.TryInvert4x4(new byte[16], new byte[17]));
    }

    private static byte[] Multiply(byte[] a, byte[] b)
    {
        var result = new byte[16];
        for (var r = 0; r < 4; r++)
        {
            for (var c = 0; c < 4; c++)
            {
                byte sum = 0;
                for (var k = 0; k < 4; k++)
                {
                    sum ^= Gf256.Multiply(a[(4 * r) + k], b[(4 * k) + c]);
                }

                result[(4 * r) + c] = sum;
            }
        }

        return result;
    }
}
