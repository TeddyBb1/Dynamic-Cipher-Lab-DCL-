using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class RotateWords32Tests
{
    [Fact]
    public void Every_amount_at_every_word_matches_the_oracle_and_bit_arithmetic()
    {
        for (var word = 0; word < 4; word++)
        {
            for (var amount = 0; amount < 32; amount++)
            {
                var amounts = new byte[4];
                amounts[word] = (byte)amount;
                if (amount == 0)
                {
                    amounts[(word + 1) % 4] = 1; // the all-zero configuration is rejected
                }

                var t = new RotateWords32Transformation(amounts);
                for (var bit = 0; bit < 32; bit++)
                {
                    var s = new byte[16];
                    s[(4 * word) + (bit / 8)] = (byte)(1 << (bit % 8));
                    var expected = Oracles.Rotate(amounts, s, left: true);
                    var actual = (byte[])s.Clone();
                    t.Forward(actual);
                    Assert.Equal(expected, actual);

                    // The single set bit moves to bit (bit + amount) mod 32 of the same word: little-endian bit numbering.
                    var target = (bit + amounts[word]) % 32;
                    Assert.Equal((byte)(1 << (target % 8)), actual[(4 * word) + (target / 8)]);

                    t.Inverse(actual);
                    Assert.Equal(s, actual);
                    Assert.Equal(Oracles.Rotate(amounts, expected, left: false), s);
                }
            }
        }
    }

    [Fact]
    public void Little_endian_interpretation_is_explicit()
    {
        var t = new RotateWords32Transformation([8, 0, 0, 0]);
        var s = new byte[16];
        s[0] = 0x01;
        s[1] = 0x02;
        s[2] = 0x03;
        s[3] = 0x04;
        t.Forward(s);

        // Word 0x04030201 rotated left by 8 is 0x03020104, stored little-endian as 04 01 02 03.
        Assert.Equal(new byte[] { 0x04, 0x01, 0x02, 0x03 }, s[..4]);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(31)]
    public void Landmark_amounts_round_trip_on_all_words(int amount)
    {
        var t = new RotateWords32Transformation([(byte)amount, (byte)amount, (byte)amount, (byte)amount]);
        var random = new Random(amount);
        for (var i = 0; i < 1000; i++)
        {
            var s = new byte[16];
            random.NextBytes(s);
            var f = (byte[])s.Clone();
            t.Forward(f);
            Assert.Equal(Oracles.Rotate([(byte)amount, (byte)amount, (byte)amount, (byte)amount], s, true), f);
            t.Inverse(f);
            Assert.Equal(s, f);
        }
    }

    [Fact]
    public void Mixed_configurations_use_independent_amounts_per_word()
    {
        var amounts = new byte[] { 1, 8, 16, 31 };
        var t = new RotateWords32Transformation(amounts);
        var s = Enumerable.Repeat((byte)0x81, 16).ToArray();
        t.Forward(s);
        Assert.Equal(Oracles.Rotate(amounts, Enumerable.Repeat((byte)0x81, 16).ToArray(), true), s);
        Assert.NotEqual(s[..4], s[4..8]);
    }

    [Fact]
    public void Boundary_states_are_fixed_or_moved_as_expected()
    {
        var t = new RotateWords32Transformation([5, 9, 13, 17]);
        var zero = new byte[16];
        t.Forward(zero);
        Assert.All(zero, b => Assert.Equal(0, b));
        var ones = Enumerable.Repeat((byte)0xFF, 16).ToArray();
        t.Forward(ones);
        Assert.All(ones, b => Assert.Equal(0xFF, b));
    }

    [Fact]
    public void A_zero_amount_leaves_its_word_unchanged()
    {
        var t = new RotateWords32Transformation([0, 3, 0, 5]);
        var s = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var original = (byte[])s.Clone();
        t.Forward(s);
        Assert.Equal(original[..4], s[..4]);
        Assert.Equal(original[8..12], s[8..12]);
        Assert.NotEqual(original[4..8], s[4..8]);
    }

    [Fact]
    public void Invalid_parameters_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([0, 0, 0, 0]));
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([32, 0, 0, 0]));
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([1, 2, 3, 255]));
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([]));
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([1, 2, 3]));
        Assert.Throws<ArgumentException>(() => new RotateWords32Transformation([1, 2, 3, 4, 5]));
    }

    [Fact]
    public void Wrong_state_length_is_rejected_without_modifying_the_state()
    {
        var t = new RotateWords32Transformation([1, 2, 3, 4]);
        foreach (var length in new[] { 0, 4, 15, 17, 32 })
        {
            var s = Enumerable.Repeat((byte)0x3C, length).ToArray();
            Assert.Throws<ArgumentException>(() => t.Forward(s));
            Assert.Throws<ArgumentException>(() => t.Inverse(s));
            Assert.All(s, b => Assert.Equal(0x3C, b));
        }
    }
}
