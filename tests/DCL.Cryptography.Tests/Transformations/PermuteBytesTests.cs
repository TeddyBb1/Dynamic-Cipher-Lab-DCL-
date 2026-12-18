using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class PermuteBytesTests
{
    private static byte[][] Permutations() =>
    [
        TestProfiles.ReversedPermutation(),
        Configurations.Cyclic(1),
        Configurations.Cyclic(15),
        Configurations.Cyclic(5),
        Oracles.RandomPermutation(16, 11),
        Oracles.RandomPermutation(16, 12),
        Oracles.RandomPermutation(16, 13),
        [1, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], // 3-cycle: not self-inverse
    ];

    [Fact]
    public void Forward_follows_out_i_equals_in_p_i()
    {
        // Hand-computed: p = [1,2,0,3,...]; input 00..0f -> 01 02 00 03 04 ...
        var t = new PermuteBytesTransformation([1, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        var s = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        t.Forward(s);
        Assert.Equal(new byte[] { 1, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, s);

        // Marker at input position 0: it must appear where p[i] == 0, i.e. at output index 2 (the opposite convention would give index 1).
        var marker = new byte[16];
        marker[0] = 0xEE;
        t.Forward(marker);
        Assert.Equal(0xEE, marker[2]);
        Assert.Equal(0, marker[1]);
        t.Inverse(marker);
        Assert.Equal(0xEE, marker[0]);
    }

    [Fact]
    public void Single_position_markers_land_where_the_documented_direction_puts_them()
    {
        foreach (var p in Permutations())
        {
            var t = new PermuteBytesTransformation(p);
            for (var source = 0; source < 16; source++)
            {
                var s = new byte[16];
                s[source] = 0xAB;
                t.Forward(s);
                var destination = Array.IndexOf(p, (byte)source);
                Assert.Equal(0xAB, s[destination]);
                Assert.Equal(1, s.Count(b => b == 0xAB));
                t.Inverse(s);
                Assert.Equal(0xAB, s[source]);
            }
        }
    }

    [Fact]
    public void Matches_the_oracle_in_both_directions_on_deterministic_states()
    {
        var random = new Random(5150);
        foreach (var p in Permutations())
        {
            var t = new PermuteBytesTransformation(p);
            for (var i = 0; i < 500; i++)
            {
                var input = new byte[16];
                random.NextBytes(input);
                var f = (byte[])input.Clone();
                t.Forward(f);
                Assert.Equal(Oracles.Permute(p, input), f);
                var g = (byte[])input.Clone();
                t.Inverse(g);
                Assert.Equal(Oracles.PermuteInverse(p, input), g);
                t.Forward(g);
                Assert.Equal(input, g);
            }
        }
    }

    [Fact]
    public void A_non_self_inverse_permutation_distinguishes_forward_from_inverse()
    {
        var t = new PermuteBytesTransformation(Configurations.Cyclic(1));
        var a = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var b = (byte[])a.Clone();
        t.Forward(a);
        t.Inverse(b);
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void The_reverse_permutation_is_self_inverse()
    {
        var t = new PermuteBytesTransformation(TestProfiles.ReversedPermutation());
        var a = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var b = (byte[])a.Clone();
        t.Forward(a);
        t.Inverse(b);
        Assert.Equal(a, b);
    }

    [Fact]
    public void Constructor_copies_the_permutation()
    {
        var p = Configurations.Cyclic(3);
        var t = new PermuteBytesTransformation(p);
        Array.Reverse(p);
        var s = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        t.Forward(s);
        Assert.Equal(Oracles.Permute(Configurations.Cyclic(3), Enumerable.Range(0, 16).Select(i => (byte)i).ToArray()), s);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void Wrong_length_is_rejected(int length) =>
        Assert.Throws<ArgumentException>(() => new PermuteBytesTransformation(new byte[length]));

    [Fact]
    public void Duplicate_out_of_range_and_identity_descriptors_are_rejected()
    {
        var duplicate = Configurations.Cyclic(1);
        duplicate[5] = duplicate[6];
        Assert.Throws<ArgumentException>(() => new PermuteBytesTransformation(duplicate));

        var outOfRange = Configurations.Cyclic(1);
        outOfRange[5] = 16;
        Assert.Throws<ArgumentException>(() => new PermuteBytesTransformation(outOfRange));

        Assert.Throws<ArgumentException>(() => new PermuteBytesTransformation(TestProfiles.IdentityPermutation(16)));
        Assert.Throws<ArgumentException>(() => new PermuteBytesTransformation(new byte[16]));
    }

    [Fact]
    public void Wrong_state_length_is_rejected_without_modifying_the_state()
    {
        var t = new PermuteBytesTransformation(Configurations.Cyclic(1));
        foreach (var length in new[] { 0, 15, 17 })
        {
            var s = Enumerable.Range(0, length).Select(i => (byte)(i + 1)).ToArray();
            var copy = (byte[])s.Clone();
            Assert.Throws<ArgumentException>(() => t.Forward(s));
            Assert.Throws<ArgumentException>(() => t.Inverse(s));
            Assert.Equal(copy, s);
        }
    }
}
