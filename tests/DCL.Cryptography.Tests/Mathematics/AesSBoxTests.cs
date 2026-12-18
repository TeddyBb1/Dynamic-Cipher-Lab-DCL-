using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Tests.Analysis;

namespace DCL.Cryptography.Tests.Mathematics;

public sealed class AesSBoxTests
{
    [Fact]
    public void The_literal_table_equals_the_table_built_from_the_FIPS_197_definition()
    {
        Assert.Equal(NaiveSBoxReference.AesFromDefinition(), AesSBox.Table.ToArray());
    }

    [Fact]
    public void The_table_matches_published_FIPS_197_entries_and_digest()
    {
        var t = AesSBox.Table;
        Assert.Equal(256, t.Length);
        Assert.Equal(0x63, t[0x00]);
        Assert.Equal(0x7C, t[0x01]);
        Assert.Equal(0xED, t[0x53]); // FIPS 197 section 5.1.1 worked example: S(53) = ED
        Assert.Equal(0xCA, t[0x10]);
        Assert.Equal(0x16, t[0xFF]);
        Assert.Equal(
            "c2d8e5eed6cbebd8625fc18f81486a7733c04f9b0129ffbe974c68b90308b4f2",
            Convert.ToHexString(SHA256.HashData(t)).ToLowerInvariant());
    }

    [Fact]
    public void The_table_is_a_permutation_without_fixed_points_and_with_the_published_cycle_structure()
    {
        var t = AesSBox.Table.ToArray();
        Assert.True(SBoxAnalyzer.IsBijective(t));
        Assert.Equal(0, SBoxAnalyzer.FixedPoints(t));
        Assert.Equal([2, 27, 59, 81, 87], SBoxAnalyzer.CycleLengths(t)); // computed independently by the Python oracle
        for (var x = 0; x < 256; x++)
        {
            Assert.NotEqual((byte)(x ^ 0xFF), t[x]); // no opposite fixed point either
        }
    }

    [Fact]
    public void Exhaustive_AES_reference_metrics_ddt_lat_nonlinearity_and_degree()
    {
        var t = AesSBox.Table.ToArray();

        var ddt = SBoxAnalyzer.ComputeDdt(t);
        Assert.Equal(256, ddt[0]);
        var histogram = ddt.Skip(256).GroupBy(v => v).ToDictionary(g => g.Key, g => g.Count());
        Assert.Equal(new Dictionary<int, int> { [0] = 32895, [2] = 32130, [4] = 255 }, histogram);
        Assert.Equal(4, SBoxAnalyzer.DifferentialUniformity(t));

        var lat = SBoxAnalyzer.ComputeLat(t);
        var maxLat = 0;
        for (var a = 0; a < 256; a++)
        {
            for (var b = 1; b < 256; b++)
            {
                maxLat = Math.Max(maxLat, Math.Abs(lat[(a * 256) + b]));
            }
        }

        Assert.Equal(16, maxLat);
        Assert.Equal(32, SBoxAnalyzer.MaxAbsWalsh(t));
        Assert.Equal(112, SBoxAnalyzer.Nonlinearity(t));
        Assert.Equal(7, SBoxAnalyzer.AlgebraicDegree(t));
    }
}
