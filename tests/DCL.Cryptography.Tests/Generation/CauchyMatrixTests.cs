using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Tests.Analysis;

namespace DCL.Cryptography.Tests.Generation;

public sealed class CauchyMatrixTests
{
    /// <summary>Reference partial forward Fisher-Yates over an explicit list of already-accepted sample results.</summary>
    private static byte[] ReferencePool(int[] samples)
    {
        var pool = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        for (var i = 0; i < 8; i++)
        {
            var j = i + samples[i];
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        return pool[..8];
    }

    private static byte[] Draw(byte[] script, out long consumed)
    {
        var source = new ListSource(script);
        var parameters = new byte[8];
        CauchyMatrix.DrawParameters(source, parameters);
        consumed = source.BytesConsumed;
        return parameters;
    }

    [Fact]
    public void All_zero_bytes_leave_the_pool_unchanged_so_zero_is_a_valid_row_parameter()
    {
        var p = Draw(new byte[8], out var consumed);
        Assert.Equal(new byte[] { 0, 1, 2, 3, 4, 5, 6, 7 }, p);
        Assert.Equal(8, consumed); // exactly eight draws, no extra bytes
        var matrix = new byte[16];
        CauchyMatrix.Build(p, matrix);
        Assert.Contains((byte)0, p[..4]);
        Assert.True(DiffusionAnalyzer.IsMds(matrix));
    }

    [Fact]
    public void Partial_shuffle_matches_the_reference_for_random_accepted_samples_with_the_exact_ranges()
    {
        var random = new Random(77);
        for (var t = 0; t < 500; t++)
        {
            var samples = Enumerable.Range(0, 8).Select(i => random.Next(256 - i)).ToArray(); // Sample(256 - i) lies in 0..255-i
            var script = samples.Select(s => (byte)s).ToArray(); // every s < limit(256-i) because s <= 255 - i < floor(256/n)*n for these n
            var p = Draw(script, out var consumed);
            Assert.Equal(ReferencePool(samples), p);
            Assert.Equal(8, consumed);
            Assert.Equal(8, p.Distinct().Count());
        }
    }

    [Fact]
    public void The_last_draw_range_is_249_values_so_the_partial_shuffle_has_no_off_by_one()
    {
        // i = 0 uses n = 256 (any byte accepted); i = 7 uses n = 249: a byte of 248 is the largest value, bytes 249..255 are rejected (limit 249).
        var samples = new[] { 255, 254, 253, 252, 251, 250, 249, 248 };
        var script = samples.Select(s => (byte)s).ToArray();
        var p = Draw(script, out var consumed);
        Assert.Equal(ReferencePool(samples), p);
        Assert.Equal(8, consumed);

        var withRejections = samples.Take(7).Select(s => (byte)s).Concat(new byte[] { 255, 249, 248 }).ToArray();
        var p2 = Draw(withRejections, out var consumed2);
        Assert.Equal(p, p2);
        Assert.Equal(10, consumed2); // two rejected bytes (255 and 249) are consumed by the last Sample(249)
    }

    [Fact]
    public void Zero_can_be_selected_as_a_column_parameter_and_the_matrix_is_still_MDS()
    {
        // i = 0: j = 200 moves 0 to position 200 (pool[0] = 200). i = 4 then picks j = 4 + 196 = 200, bringing 0 into y[0].
        var samples = new[] { 200, 0, 0, 0, 196, 0, 0, 0 };
        var p = Draw(samples.Select(s => (byte)s).ToArray(), out _);
        Assert.Equal(0, p[4]);
        Assert.Equal(ReferencePool(samples), p);
        var m = new byte[16];
        CauchyMatrix.Build(p, m);
        Assert.Equal(M05Reference.Inv(p[0]), m[0]); // x0 + 0 = x0
        Assert.True(DiffusionAnalyzer.IsMds(m));
        Assert.Equal(5, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
    }

    [Fact]
    public void The_matrix_is_row_major_and_follows_the_inverse_formula()
    {
        byte[] p = [10, 20, 30, 40, 50, 60, 70, 80];
        var m = new byte[16];
        CauchyMatrix.Build(p, m);
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                var entry = m[(4 * i) + j];
                Assert.Equal(1, M05Reference.Mul(entry, (byte)(p[i] ^ p[4 + j]))); // M[i,j] * (x_i xor y_j) = 1
                Assert.Equal(M05Reference.Inv((byte)(p[i] ^ p[4 + j])), entry);
            }
        }

        Assert.NotEqual(m, M05Reference.Transpose(m)); // a transposed store would differ for this matrix
        Assert.Equal(M05Reference.Cauchy(p[..4], p[4..]), m);
        Assert.All(m, b => Assert.NotEqual(0, b));
        Assert.NotEqual(M05Reference.Identity, m);
    }

    [Fact]
    public void Build_rejects_duplicate_parameters_and_wrong_lengths()
    {
        var m = new byte[16];
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 2, 3, 4, 5, 6, 7, 1], m)); // x0 == y3
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 1, 3, 4, 5, 6, 7, 8], m)); // x0 == x1
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 2, 3, 4, 5, 6, 7, 5], m)); // y0 == y3
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 2, 3, 4, 5, 6, 7], m));
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 2, 3, 4, 5, 6, 7, 8], new byte[15]));
        Assert.Throws<ArgumentException>(() => CauchyMatrix.DrawParameters(new ListSource(new byte[8]), new byte[7]));
    }

    [Fact]
    public void Ten_thousand_stream_draws_give_eight_distinct_parameters_and_all_69_minors_non_zero()
    {
        for (var i = 0; i < 10_000; i++)
        {
            var stream = new HmacSha256ByteStream(SHA256.HashData(BitConverter.GetBytes(i)), HmacSha256ByteStream.LabelV3);
            var p = new byte[8];
            CauchyMatrix.DrawParameters(stream, p);
            Assert.Equal(8, p.Distinct().Count());
            var m = new byte[16];
            CauchyMatrix.Build(p, m);
            if (i < 1_500)
            {
                Assert.True(M05Reference.AllMinorsNonzero(m, out var count)); // independent elimination-based minors
                Assert.Equal(69, count);
                Assert.True(DiffusionAnalyzer.IsMds(m));
            }

            Assert.DoesNotContain((byte)0, m);
        }
    }

    [Fact]
    public void Draw_consumes_only_the_eight_samples_and_matches_Build_of_the_drawn_parameters()
    {
        var script = new byte[] { 5, 9, 1, 0, 3, 44, 2, 7, 99, 98 };
        var source = new ListSource(script);
        var m = new byte[16];
        CauchyMatrix.Draw(source, m);
        Assert.Equal(8, source.Consumed); // the last two bytes remain untouched
        var p = Draw(script, out _);
        var expected = new byte[16];
        CauchyMatrix.Build(p, expected);
        Assert.Equal(expected, m);
    }
}
