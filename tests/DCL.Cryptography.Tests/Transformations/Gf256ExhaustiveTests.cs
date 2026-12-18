using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>Checks the production field arithmetic against an independent oracle over the whole domain.</summary>
public sealed class Gf256ExhaustiveTests
{
    [Fact]
    public void All_65536_products_match_the_independent_oracle()
    {
        for (var a = 0; a < 256; a++)
        {
            for (var b = 0; b < 256; b++)
            {
                Assert.True(Oracles.Gf(a, b) == Gf256.Multiply((byte)a, (byte)b), $"{a:X2} * {b:X2}");
            }
        }
    }

    [Fact]
    public void The_oracle_agrees_with_published_FIPS_197_values()
    {
        Assert.Equal(0xC1, Oracles.Gf(0x57, 0x83));
        Assert.Equal(0xFE, Oracles.Gf(0x57, 0x13));
        Assert.Equal(0xAE, Oracles.Gf(0x57, 0x02));
        Assert.Equal(0x47, Oracles.Gf(0x57, 0x04));
        Assert.Equal(0x8E, Oracles.Gf(0x57, 0x08));
        Assert.Equal(0x07, Oracles.Gf(0x57, 0x10));
    }

    [Fact]
    public void Identities_and_zero_hold_for_every_element()
    {
        for (var a = 0; a < 256; a++)
        {
            Assert.Equal((byte)a, Gf256.Multiply((byte)a, 1));
            Assert.Equal((byte)a, Gf256.Multiply(1, (byte)a));
            Assert.Equal(0, Gf256.Multiply((byte)a, 0));
            Assert.Equal(0, Gf256.Multiply(0, (byte)a));
        }
    }

    [Fact]
    public void All_255_nonzero_elements_have_the_inverse_the_oracle_finds()
    {
        for (var a = 1; a < 256; a++)
        {
            var inverse = Gf256.Inverse((byte)a);
            Assert.Equal(1, Gf256.Multiply((byte)a, inverse));
            Assert.Equal(1, Gf256.Multiply(inverse, (byte)a));
            Assert.Equal(Oracles.GfInverse((byte)a), inverse);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => Gf256.Inverse(0));
    }

    [Fact]
    public void Multiplication_is_commutative_and_distributes_over_xor_on_samples()
    {
        var random = new Random(31);
        for (var i = 0; i < 20_000; i++)
        {
            var a = (byte)random.Next(256);
            var b = (byte)random.Next(256);
            var c = (byte)random.Next(256);
            Assert.Equal(Gf256.Multiply(a, b), Gf256.Multiply(b, a));
            Assert.Equal(Gf256.Multiply(a, (byte)(b ^ c)), (byte)(Gf256.Multiply(a, b) ^ Gf256.Multiply(a, c)));
            Assert.Equal(Gf256.Multiply(Gf256.Multiply(a, b), c), Gf256.Multiply(a, Gf256.Multiply(b, c)));
        }
    }
}
