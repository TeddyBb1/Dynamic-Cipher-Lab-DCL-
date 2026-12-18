using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class XorRoundKeyTests
{
    [Fact]
    public void Forward_and_inverse_are_identical_for_synthetic_keys()
    {
        var random = new Random(77);
        foreach (var key in new[] { Configurations.SyntheticKeyZero, Configurations.SyntheticKeyOnes, Configurations.SyntheticKeyAlternating, Configurations.SyntheticKeyRandom })
        {
            using var t = new XorRoundKeyTransformation(key);
            for (var i = 0; i < 500; i++)
            {
                var input = new byte[16];
                random.NextBytes(input);
                var f = (byte[])input.Clone();
                var g = (byte[])input.Clone();
                t.Forward(f);
                t.Inverse(g);
                Assert.Equal(Oracles.Xor(key, input), f);
                Assert.Equal(f, g);
                t.Inverse(f);
                Assert.Equal(input, f);
            }
        }
    }

    [Fact]
    public void Zero_key_is_the_identity_and_ones_key_complements()
    {
        var s = Enumerable.Range(0, 16).Select(i => (byte)(i * 11)).ToArray();
        using (var zero = new XorRoundKeyTransformation(Configurations.SyntheticKeyZero))
        {
            var a = (byte[])s.Clone();
            zero.Forward(a);
            Assert.Equal(s, a);
        }

        using var ones = new XorRoundKeyTransformation(Configurations.SyntheticKeyOnes);
        var b = (byte[])s.Clone();
        ones.Forward(b);
        Assert.Equal(s.Select(x => (byte)~x).ToArray(), b);
    }

    [Fact]
    public void Each_key_bit_flips_exactly_the_matching_state_bit()
    {
        for (var bit = 0; bit < 128; bit++)
        {
            var key = new byte[16];
            key[bit / 8] = (byte)(1 << (bit % 8));
            using var t = new XorRoundKeyTransformation(key);
            var s = new byte[16];
            t.Forward(s);
            Assert.Equal(key, s);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void Invalid_subkey_lengths_are_rejected_without_revealing_the_content(int length)
    {
        var key = Enumerable.Repeat((byte)0xC3, length).ToArray();
        var e = Assert.Throws<ArgumentException>(() => new XorRoundKeyTransformation(key));
        Assert.DoesNotContain("c3c3", e.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Invalid_state_lengths_are_rejected_without_modifying_the_state()
    {
        using var t = new XorRoundKeyTransformation(Configurations.SyntheticKeyRandom);
        foreach (var length in new[] { 0, 15, 17, 32 })
        {
            var s = Enumerable.Repeat((byte)0x42, length).ToArray();
            Assert.Throws<ArgumentException>(() => t.Forward(s));
            Assert.Throws<ArgumentException>(() => t.Inverse(s));
            Assert.All(s, b => Assert.Equal(0x42, b));
        }
    }

    [Fact]
    public void The_subkey_is_copied_so_the_callers_buffer_may_be_cleared()
    {
        var key = (byte[])Configurations.SyntheticKeyRandom.Clone();
        using var t = new XorRoundKeyTransformation(key);
        Array.Clear(key);
        var s = new byte[16];
        t.Forward(s);
        Assert.Equal(Configurations.SyntheticKeyRandom, s);
    }

    [Fact]
    public void Nothing_secret_appears_in_ToString_or_exception_messages()
    {
        var key = Enumerable.Range(0, 16).Select(i => (byte)(0xD0 + i)).ToArray();
        var t = new XorRoundKeyTransformation(key);
        Assert.Equal("XorRoundKeyTransformation", t.ToString());

        t.Dispose();
        var e = Assert.Throws<ObjectDisposedException>(() => t.Forward(new byte[16]));
        Assert.DoesNotMatch("[0-9A-Fa-f]{8}", e.Message);
    }

    [Fact]
    public void Dispose_disables_the_instance_and_is_idempotent_and_does_not_leak_the_key_into_later_calls()
    {
        var t = new XorRoundKeyTransformation(Configurations.SyntheticKeyOnes);
        var s = new byte[16];
        t.Forward(s);
        Assert.All(s, b => Assert.Equal(0xFF, b));

        t.Dispose();
        t.Dispose();
        var after = new byte[16];
        Assert.Throws<ObjectDisposedException>(() => t.Forward(after));
        Assert.Throws<ObjectDisposedException>(() => t.Inverse(after));
        Assert.All(after, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_zeroes_the_private_subkey_copy()
    {
        var t = new XorRoundKeyTransformation(Configurations.SyntheticKeyOnes);
        var field = typeof(XorRoundKeyTransformation).GetField("_subkey", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var copy = (byte[])field.GetValue(t)!;
        Assert.All(copy, b => Assert.Equal(0xFF, b));
        t.Dispose();
        Assert.All(copy, b => Assert.Equal(0, b));
    }
}
