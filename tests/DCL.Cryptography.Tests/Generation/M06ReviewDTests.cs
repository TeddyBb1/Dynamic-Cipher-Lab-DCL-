using DCL.Cryptography.Analysis;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

/// <summary>Tests that close the gaps found by the independent test review (review D) of M06: lemma bound with distinct values (N01), stream statistics (N02), stream bounds (N09, N10),
/// the internal seed-length guard (V20) and robustness against a non-bijective hand-built byte layer (A17).</summary>
public sealed class M06ReviewDTests
{
    [Fact]
    public void Lemma_bound_adds_the_branch_numbers_of_disjoint_pairs_not_the_first_one()
    {
        // pairs (rounds 0-1), (2-3), (4-5), (6-7): 3 + 4 + 1 + 6 = 14
        Assert.Equal(14, ByteSupportTrailAnalyzer.LemmaBound([3, 9, 4, 7, 1, 2, 6], 8));
        Assert.Equal(3 + 4 + 1, ByteSupportTrailAnalyzer.LemmaBound([3, 9, 4, 7, 1, 2, 6], 6));
        Assert.Equal(3 + 4 + 1 + 1, ByteSupportTrailAnalyzer.LemmaBound([3, 9, 4, 7, 1, 2, 6], 7));
    }

    [Fact]
    public void Real_stream_statistics_report_blocks_and_bytes_consistently()
    {
        var seed = new byte[32];
        var stream = new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV4);
        _ = CipherProfileGeneratorV4.Generate(seed, stream, out var stats);
        Assert.True(stats.BytesConsumed > 0);
        Assert.Equal((int)((stats.BytesConsumed + 31) / 32), stats.BlocksProduced);
        Assert.Equal(stream.BlocksProduced, stats.BlocksProduced);
        Assert.Equal(stream.BytesConsumed, stats.BytesConsumed);
    }

    [Fact]
    public void Stream_constructor_bounds_are_exact()
    {
        var seed = new byte[32];
        Assert.Throws<ArgumentOutOfRangeException>(() => new HmacSha256ByteStream(seed, 0));
        _ = new HmacSha256ByteStream(seed, 1);
        _ = new HmacSha256ByteStream(seed, new byte[64]);
        Assert.Throws<ArgumentOutOfRangeException>(() => new HmacSha256ByteStream(seed, new byte[65]));
        var block = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, new byte[64], 0, block);
        Assert.Throws<ArgumentOutOfRangeException>(() => HmacSha256ByteStream.ComputeBlock(seed, new byte[65], 0, new byte[32]));
    }

    [Fact]
    public void The_internal_generator_rejects_a_seed_of_the_wrong_length()
    {
        var seed = new byte[5];
        var stream = new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV4);
        Assert.ThrowsAny<Exception>(() => CipherProfileGeneratorV4.Generate(seed, stream, out _));
    }

    [Fact]
    public void A_non_bijective_hand_built_layer_does_not_make_the_minimum_negative_or_zero()
    {
        var identity = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var bad = new ByteLayer(identity, new byte[16]);
        var good = new ByteLayer(identity, identity);
        var result = ByteSupportTrailAnalyzer.Minimum([bad, good]);
        Assert.True(result.Minimum > 0);
    }
}
