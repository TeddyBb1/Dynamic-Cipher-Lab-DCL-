using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class SubstituteBytesTests
{
    private static byte[][] Tables() =>
    [
        Oracles.AesSboxLiteral,
        Configurations.SwapTwo(),
        Oracles.RandomPermutation(256, 1),
        Oracles.RandomPermutation(256, 2),
        Enumerable.Range(0, 256).Select(i => (byte)(255 - i)).ToArray(),
        Enumerable.Range(0, 256).Select(i => (byte)((i + 1) % 256)).ToArray(),
    ];

    [Fact]
    public void Every_byte_value_at_every_position_maps_through_the_table_and_back()
    {
        foreach (var table in Tables())
        {
            var t = new SubstituteBytesTransformation(table);
            for (var value = 0; value < 256; value++)
            {
                for (var position = 0; position < 16; position++)
                {
                    var state = new byte[16];
                    Array.Fill(state, (byte)((value + 1) % 256));
                    state[position] = (byte)value;
                    var expected = (byte[])state.Clone();
                    expected = Oracles.Substitute(table, expected);

                    t.Forward(state);
                    Assert.Equal(expected, state);
                    t.Inverse(state);
                    Assert.Equal(Oracles.SubstituteInverse(table, expected), state);
                    Assert.Equal(value, state[position]);
                }
            }
        }
    }

    [Fact]
    public void Both_inverse_identities_hold_for_all_256_values()
    {
        foreach (var table in Tables())
        {
            var t = new SubstituteBytesTransformation(table);
            for (var value = 0; value < 256; value++)
            {
                var a = new byte[16];
                Array.Fill(a, (byte)value);
                var b = (byte[])a.Clone();
                t.Forward(a);
                t.Inverse(a);
                t.Inverse(b);
                t.Forward(b);
                Assert.All(a, x => Assert.Equal(value, x));
                Assert.All(b, x => Assert.Equal(value, x));
            }
        }
    }

    [Fact]
    public void The_inverse_table_is_consistent_with_the_table()
    {
        foreach (var table in Tables())
        {
            var t = new SubstituteBytesTransformation(table);
            for (var x = 0; x < 256; x++)
            {
                var s = new byte[16];
                s[0] = (byte)x;
                t.Forward(s);
                Assert.Equal(table[x], s[0]);
                t.Inverse(s);
                Assert.Equal(x, s[0]);
            }
        }
    }

    [Fact]
    public void The_AES_sbox_known_values_are_produced()
    {
        var t = new SubstituteBytesTransformation(Oracles.AesSboxLiteral);
        var s = new byte[16];
        s[0] = 0x00;
        s[1] = 0x53;
        s[2] = 0xFF;
        t.Forward(s);
        Assert.Equal(0x63, s[0]);
        Assert.Equal(0xED, s[1]);
        Assert.Equal(0x16, s[2]);
    }

    [Fact]
    public void Results_are_deterministic()
    {
        var t = new SubstituteBytesTransformation(Oracles.RandomPermutation(256, 8));
        var a = Enumerable.Range(0, 16).Select(i => (byte)(i * 17)).ToArray();
        var b = (byte[])a.Clone();
        t.Forward(a);
        t.Forward(b);
        Assert.Equal(a, b);
    }

    [Fact]
    public void Constructor_copies_the_table()
    {
        var table = Oracles.RandomPermutation(256, 4);
        var original = (byte[])table.Clone();
        var t = new SubstituteBytesTransformation(table);
        Array.Reverse(table);
        Array.Clear(table);

        var state = new byte[16];
        t.Forward(state);
        Assert.All(state, b => Assert.Equal(original[0], b));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(255)]
    [InlineData(257)]
    [InlineData(16)]
    public void Wrong_table_length_is_rejected(int length) =>
        Assert.Throws<ArgumentException>(() => new SubstituteBytesTransformation(new byte[length]));

    [Fact]
    public void Duplicate_values_are_rejected()
    {
        var table = Oracles.RandomPermutation(256, 5);
        table[10] = table[11];
        Assert.Throws<ArgumentException>(() => new SubstituteBytesTransformation(table));
    }

    [Fact]
    public void The_identity_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new SubstituteBytesTransformation(TestProfiles.IdentityPermutation(256)));

    [Fact]
    public void A_constant_table_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new SubstituteBytesTransformation(new byte[256]));

    [Fact]
    public void Error_messages_do_not_contain_table_bytes()
    {
        var table = Oracles.RandomPermutation(256, 6);
        table[3] = table[4];
        var e = Assert.Throws<ArgumentException>(() => new SubstituteBytesTransformation(table));
        Assert.DoesNotMatch("[0-9A-Fa-f]{8}", e.Message);
        Assert.Equal("SubstituteBytesTransformation", new SubstituteBytesTransformation(Oracles.AesSboxLiteral).ToString());
    }

    [Fact]
    public void Wrong_state_length_is_rejected_without_modifying_the_state()
    {
        var t = new SubstituteBytesTransformation(Oracles.AesSboxLiteral);
        foreach (var length in new[] { 0, 15, 17, 32 })
        {
            var s = Enumerable.Repeat((byte)0x5A, length).ToArray();
            Assert.Throws<ArgumentException>(() => t.Forward(s));
            Assert.Throws<ArgumentException>(() => t.Inverse(s));
            Assert.All(s, b => Assert.Equal(0x5A, b));
        }
    }

    [Fact]
    public void D06_the_inverse_table_is_derived_from_the_validated_snapshot()
    {
        // Mutating the caller's array after construction must change neither direction.
        var table = Oracles.RandomPermutation(256, 61);
        var expected = (byte[])table.Clone();
        var t = new SubstituteBytesTransformation(table);
        Array.Reverse(table);
        for (var x = 0; x < 256; x++)
        {
            var s = new byte[16];
            s[0] = (byte)x;
            t.Forward(s);
            Assert.Equal(expected[x], s[0]);
            t.Inverse(s);
            Assert.Equal(x, s[0]);
        }
    }
}
