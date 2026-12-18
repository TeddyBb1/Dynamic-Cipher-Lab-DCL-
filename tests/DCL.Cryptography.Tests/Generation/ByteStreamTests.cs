using System.Security.Cryptography;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

public sealed class ByteStreamTests
{
    private static byte[] Block(byte[] seed, byte[] counterBytes, string label = "DCL-128/v1/profile")
    {
        // Independent construction of the data string: label || counter (4 bytes, big-endian) || 0x01.
        var data = System.Text.Encoding.ASCII.GetBytes(label).Concat(counterBytes).Append((byte)1).ToArray();
        return HMACSHA256.HashData(seed, data);
    }

    private static byte[] Read(HmacSha256ByteStream s, int count) => Enumerable.Range(0, count).Select(_ => s.Next()).ToArray();

    [Theory]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000", "ee3f5bdd84d1227f26ad178657329781a5b5b36132c9dbf47fe8db21424bc315")]
    [InlineData("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "774cc611d21b7a13e89d58e33a71de134803fa58925f6fab48ad44e6dd548bd1")]
    [InlineData("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ea98c22967a139583029009a17578c649d5f4271c2283230743719033c45b981")]
    public void The_first_block_matches_the_external_reference(string seedHex, string expectedHex)
    {
        var stream = new HmacSha256ByteStream(Convert.FromHexString(seedHex));
        Assert.Equal(expectedHex, Convert.ToHexString(Read(stream, 32)).ToLowerInvariant());
    }

    [Fact]
    public void Blocks_follow_the_counter_in_sequence_and_bytes_cross_block_boundaries_seamlessly()
    {
        var seed = Enumerable.Range(0, 32).Select(i => (byte)(i * 7)).ToArray();
        var expected = Block(seed, [0, 0, 0, 0]).Concat(Block(seed, [0, 0, 0, 1])).Concat(Block(seed, [0, 0, 0, 2])).ToArray();
        var stream = new HmacSha256ByteStream(seed);

        // Read in awkward chunks that straddle the 32-byte boundaries.
        var actual = Read(stream, 5).Concat(Read(stream, 27)).Concat(Read(stream, 1)).Concat(Read(stream, 31)).Concat(Read(stream, 32)).ToArray();
        Assert.Equal(expected, actual);
        Assert.Equal(3, stream.BlocksProduced);
        Assert.Equal(96, stream.BytesConsumed);
    }

    [Theory]
    [InlineData(1u, new byte[] { 0, 0, 0, 1 })]
    [InlineData(255u, new byte[] { 0, 0, 0, 255 })]
    [InlineData(256u, new byte[] { 0, 0, 1, 0 })]
    [InlineData(65535u, new byte[] { 0, 0, 255, 255 })]
    [InlineData(65536u, new byte[] { 0, 1, 0, 0 })]
    public void The_counter_is_four_bytes_big_endian(uint counter, byte[] encoded)
    {
        var seed = Enumerable.Repeat((byte)0x5A, 32).ToArray();
        var actual = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, counter, actual);
        Assert.Equal(Block(seed, encoded), actual);

        var littleEndian = encoded.Reverse().ToArray();
        if (!littleEndian.SequenceEqual(encoded))
        {
            Assert.NotEqual(Block(seed, littleEndian), actual);
        }
    }

    [Fact]
    public void The_domain_label_is_exact_ascii_without_terminator_and_separates_the_stream()
    {
        Assert.Equal("DCL-128/v1/profile"u8.ToArray(), HmacSha256ByteStream.Label.ToArray());
        Assert.Equal(18, HmacSha256ByteStream.Label.Length);

        var seed = new byte[32];
        var actual = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, 0, actual);
        Assert.NotEqual(Block(seed, [0, 0, 0, 0], "DCL-128/v1/profile\0"), actual);
        Assert.NotEqual(Block(seed, [0, 0, 0, 0], "DCL-128/v2/profile"), actual);
        Assert.NotEqual(Block(seed, [0, 0, 0, 0], "DCL-128/v1/transform"), actual);
    }

    [Fact]
    public void The_stream_never_wraps_and_fails_explicitly_after_the_last_block()
    {
        var stream = new HmacSha256ByteStream(new byte[32], maxBlocks: 2);
        Read(stream, 64);
        var e = Assert.Throws<ProfileGenerationException>(() => stream.Next());
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
        Assert.Equal(2, stream.BlocksProduced);
        Assert.Equal(65_536, HmacSha256ByteStream.MaxBlocks);
    }

    [Fact]
    public void Two_streams_over_the_same_seed_are_independent_and_equal()
    {
        var seed = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var a = new HmacSha256ByteStream(seed);
        var b = new HmacSha256ByteStream(seed);
        Read(a, 40);
        Assert.Equal(Read(new HmacSha256ByteStream(seed), 100)[40..], Read(a, 60));
        Assert.Equal(Read(b, 100)[..32], Read(new HmacSha256ByteStream(seed), 32));
    }
}
