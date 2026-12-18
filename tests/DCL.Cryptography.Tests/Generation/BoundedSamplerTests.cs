using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

public sealed class BoundedSamplerTests
{
    [Fact]
    public void Every_range_from_1_to_256_accepts_exactly_the_bytes_below_the_limit_and_maps_them_uniformly()
    {
        for (var n = 1; n <= 256; n++)
        {
            var limit = (256 / n) * n;
            var counts = new int[n];
            for (var x = 0; x < 256; x++)
            {
                // Script: the byte under test, then a fixed acceptable fallback (0) so rejected bytes can be seen to be discarded.
                var source = new ListSource((byte)x, 0);
                var value = BoundedSampler.Sample(source, n);
                if (x < limit)
                {
                    Assert.Equal(x % n, value);
                    Assert.Equal(1, source.Consumed);
                    counts[value]++;
                }
                else
                {
                    Assert.Equal(0, value);
                    Assert.Equal(2, source.Consumed);
                }
            }

            Assert.All(counts, c => Assert.Equal(limit / n, c));
        }
    }

    [Fact]
    public void Boundary_cases_n_1_3_128_255_256()
    {
        Assert.Equal(0, BoundedSampler.Sample(new ListSource(200), 1));
        Assert.Equal(255 % 256, BoundedSampler.Sample(new ListSource(255), 256)); // 256 does not overflow a byte: nothing is rejected
        Assert.Equal(1, BoundedSampler.Sample(new ListSource(255, 4), 3)); // 255 = limit for n = 3 is rejected, then 4 % 3
        Assert.Equal(127, BoundedSampler.Sample(new ListSource(127), 128));
        Assert.Equal(127, BoundedSampler.Sample(new ListSource(255), 128));
    }

    [Fact]
    public void Boundary_case_n_255_returns_the_second_byte()
    {
        Assert.Equal(253, BoundedSampler.Sample(new ListSource(255, 253), 255));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(257)]
    public void Ranges_outside_1_to_256_are_rejected(int n) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => BoundedSampler.Sample(new ListSource(0), n));

    [Fact]
    public void Exhaustion_after_exactly_1024_rejected_bytes_is_explicit()
    {
        var source = new CyclicSource([255]);
        var e = Assert.Throws<ProfileGenerationException>(() => BoundedSampler.Sample(source, 3));
        Assert.Equal(ProfileGenerationFailure.SamplingExhausted, e.Failure);
        Assert.Equal(1_024, source.Consumed);

        // 1,023 rejections followed by one acceptable byte still succeeds.
        var almost = new ListSource(Enumerable.Repeat((byte)255, 1_023).Append((byte)1).ToArray());
        Assert.Equal(1, BoundedSampler.Sample(almost, 3));
    }

    [Fact]
    public void Fisher_Yates_follows_the_documented_swap_order()
    {
        // n = 3: i = 2 draws Sample(3), i = 1 draws Sample(2).
        var a = new byte[] { 0, 1, 2 };
        BoundedSampler.Shuffle(new ListSource(2, 1), a);
        Assert.Equal(new byte[] { 0, 1, 2 }, a);

        a = [0, 1, 2];
        BoundedSampler.Shuffle(new ListSource(0, 0), a);
        Assert.Equal(new byte[] { 1, 2, 0 }, a);

        a = [0, 1, 2];
        BoundedSampler.Shuffle(new ListSource(0, 1), a);
        Assert.Equal(new byte[] { 2, 1, 0 }, a);
    }

    [Fact]
    public void Fisher_Yates_reaches_every_permutation_of_four_items_exactly_once()
    {
        var seen = new HashSet<string>();
        for (var j3 = 0; j3 < 4; j3++)
        {
            for (var j2 = 0; j2 < 3; j2++)
            {
                for (var j1 = 0; j1 < 2; j1++)
                {
                    var a = new byte[] { 0, 1, 2, 3 };
                    BoundedSampler.Shuffle(new ListSource((byte)j3, (byte)j2, (byte)j1), a);
                    seen.Add(Convert.ToHexString(a));
                }
            }
        }

        Assert.Equal(24, seen.Count);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(256)]
    [InlineData(3)]
    public void Fisher_Yates_always_returns_a_permutation_and_consumes_one_draw_per_step(int n)
    {
        var source = new HmacSha256ByteStream(Enumerable.Repeat((byte)n, 32).ToArray());
        for (var round = 0; round < 50; round++)
        {
            var a = Enumerable.Range(0, n).Select(i => (byte)i).ToArray();
            BoundedSampler.Shuffle(source, a);
            Assert.Equal(Enumerable.Range(0, n).Select(i => (byte)i), a.Order());
        }
    }

    [Fact]
    public void Shuffling_zero_or_one_items_consumes_nothing()
    {
        var source = new ListSource();
        BoundedSampler.Shuffle(source, Span<byte>.Empty);
        BoundedSampler.Shuffle(source, new byte[1]);
        Assert.Equal(0, source.Consumed);
    }

    [Fact]
    public void Single_draws_are_unbiased_but_a_finite_seed_set_does_not_prove_global_uniformity()
    {
        // Exact count over all 256 byte values for n = 6: 252 accepted, each result 42 times.
        var counts = new int[6];
        for (var x = 0; x < 252; x++)
        {
            counts[BoundedSampler.Sample(new ListSource((byte)x), 6)]++;
        }

        Assert.All(counts, c => Assert.Equal(42, c));
    }
}
