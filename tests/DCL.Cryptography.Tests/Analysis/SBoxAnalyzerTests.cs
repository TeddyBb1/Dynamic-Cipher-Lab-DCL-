using DCL.Cryptography.Analysis;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class SBoxAnalyzerTests
{
    private static byte[] Identity() => Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();

    private static byte[] IdentitySwap01()
    {
        var t = Identity();
        (t[0], t[1]) = (t[1], t[0]);
        return t;
    }

    private static byte[] RandomPermutation(int seed)
    {
        var t = Identity();
        new Random(seed).Shuffle(t);
        return t;
    }

    [Fact]
    public void Identity_control_is_maximally_weak()
    {
        var m = SBoxAnalyzer.Analyze(Identity());

        Assert.True(m.Bijective);
        Assert.Equal(256, m.DifferentialUniformity);
        Assert.Equal(0, m.Nonlinearity);
        Assert.Equal(1, m.AlgebraicDegree);
        Assert.Equal(256, m.FixedPoints);
        Assert.Equal(Enumerable.Repeat(1, 256), m.CycleLengths);
    }

    [Fact]
    public void Identity_with_entries_0_and_1_swapped_is_still_maximally_weak()
    {
        var m = SBoxAnalyzer.Analyze(IdentitySwap01());

        Assert.Equal(256, m.DifferentialUniformity);
        Assert.Equal(0, m.Nonlinearity);
        Assert.Equal(254, m.FixedPoints);
        Assert.Equal(Enumerable.Repeat(1, 254).Concat([2]), m.CycleLengths);
    }

    [Fact]
    public void AES_reference_metrics_via_the_aggregate_entry_point()
    {
        var m = SBoxAnalyzer.Analyze(AesSBox.Table);

        Assert.Equal(112, m.Nonlinearity);
        Assert.Equal(0, m.FixedPoints);
        Assert.Equal([2, 27, 59, 81, 87], m.CycleLengths);
        Assert.Equal(4, m.DifferentialUniformity);
        Assert.Equal(7, m.AlgebraicDegree);
    }

    public static IEnumerable<object[]> Tables()
    {
        yield return ["aes", AesSBox.Table.ToArray()];
        yield return ["identity", Identity()];
        yield return ["swap", IdentitySwap01()];
        yield return ["random-1", RandomPermutation(1)];
        yield return ["random-2", RandomPermutation(2)];
        yield return ["v1-profile-table", CipherProfileGenerator.Generate(new byte[32]).Rounds[0].Transformations[1].Parameters.ToArray()];
    }

    [Theory]
    [MemberData(nameof(Tables))]
    public void The_fast_analyser_equals_the_naive_definition_for_every_scalar_metric(string name, byte[] table)
    {
        Assert.False(string.IsNullOrEmpty(name));
        Assert.Equal(NaiveSBoxReference.DifferentialUniformity(table), SBoxAnalyzer.DifferentialUniformity(table));
        Assert.Equal(NaiveSBoxReference.Nonlinearity(table), SBoxAnalyzer.Nonlinearity(table));
        Assert.Equal(NaiveSBoxReference.Degree(table), SBoxAnalyzer.AlgebraicDegree(table));
    }

    [Theory]
    [MemberData(nameof(Tables))]
    public void The_fast_walsh_spectrum_ddt_and_lat_equal_the_naive_definition_entry_by_entry(string name, byte[] table)
    {
        Assert.NotEmpty(name);
        var walsh = SBoxAnalyzer.ComputeWalshSpectrum(table);
        var lat = SBoxAnalyzer.ComputeLat(table);
        var ddt = SBoxAnalyzer.ComputeDdt(table);
        for (var a = 0; a < 256; a++)
        {
            for (var b = 0; b < 256; b++)
            {
                var w = NaiveSBoxReference.Walsh(table, a, b);
                Assert.Equal(w, walsh[(a * 256) + b]);
                Assert.Equal(w / 2, lat[(a * 256) + b]);
                Assert.Equal(NaiveSBoxReference.Ddt(table, a, b), ddt[(a * 256) + b]);
            }
        }
    }

    [Fact]
    public void Walsh_spectrum_satisfies_Parseval_and_the_trivial_mask_conventions()
    {
        var t = RandomPermutation(3);
        var w = SBoxAnalyzer.ComputeWalshSpectrum(t);

        Assert.Equal(256, w[0]); // W[0,0] = 256: the trivial mask is not a distinguisher
        for (var b = 0; b < 256; b++)
        {
            long energy = 0;
            for (var a = 0; a < 256; a++)
            {
                energy += (long)w[(a * 256) + b] * w[(a * 256) + b];
            }

            Assert.Equal(65_536L, energy); // sum_a W[a,b]^2 = 2^16 for every mask b
        }

        for (var b = 1; b < 256; b++)
        {
            Assert.Equal(0, w[b]); // W[0,b] = 0 for a permutation (balanced components)
        }

        // The maximum including b = 0 would be 256 and nonlinearity 0; the library excludes b = 0.
        Assert.True(SBoxAnalyzer.MaxAbsWalsh(t) < 256);
        Assert.True(SBoxAnalyzer.Nonlinearity(t) > 0);
    }

    [Fact]
    public void Ddt_rows_sum_to_256_and_entries_are_even_for_permutations()
    {
        var ddt = SBoxAnalyzer.ComputeDdt(RandomPermutation(4));

        Assert.Equal(256, ddt[0]);
        for (var a = 0; a < 256; a++)
        {
            Assert.Equal(256, Enumerable.Range(0, 256).Sum(b => ddt[(a * 256) + b]));
        }

        for (var a = 1; a < 256; a++)
        {
            Assert.Equal(0, ddt[a * 256]); // a bijection never maps a non-zero input difference to output difference 0
            Assert.All(Enumerable.Range(0, 256), b => Assert.Equal(0, ddt[(a * 256) + b] % 2));
        }
    }

    [Fact]
    public void Differential_uniformity_ignores_the_trivial_input_difference()
    {
        // Row a = 0 contains 256; if it were included every table would report 256.
        Assert.Equal(4, SBoxAnalyzer.DifferentialUniformity(AesSBox.Table));
    }

    [Fact]
    public void Cycle_decomposition_of_a_hand_built_permutation()
    {
        var t = Identity();
        (t[0], t[1], t[2]) = (1, 2, 0); // a 3-cycle (0 1 2)
        (t[10], t[11]) = (11, 10);      // a transposition
        var lengths = SBoxAnalyzer.CycleLengths(t);

        Assert.Equal(Enumerable.Repeat(1, 251).Concat([2, 3]), lengths);
        Assert.Equal(256, lengths.Sum());
        Assert.Equal(251, SBoxAnalyzer.FixedPoints(t));
    }

    [Fact]
    public void A_single_256_cycle_is_reported_as_one_cycle()
    {
        var t = Enumerable.Range(0, 256).Select(i => (byte)((i + 1) % 256)).ToArray();
        Assert.Equal([256], SBoxAnalyzer.CycleLengths(t));
        Assert.Equal(0, SBoxAnalyzer.FixedPoints(t));
    }

    [Fact]
    public void Non_bijective_tables_are_detected_and_have_no_cycle_decomposition()
    {
        var constant = new byte[256];
        var m = SBoxAnalyzer.Analyze(constant);

        Assert.False(m.Bijective);
        Assert.Empty(m.CycleLengths);
        Assert.Equal(1, m.FixedPoints); // the all-zero table has exactly one fixed point, x = 0
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.CycleLengths(constant));
        Assert.False(SBoxAnalyzer.IsBijective(new byte[255]));
        Assert.False(SBoxAnalyzer.IsBijective(new byte[257]));

        var duplicate = Identity();
        duplicate[255] = 0; // 256 entries, one value twice and one missing
        Assert.False(SBoxAnalyzer.IsBijective(duplicate));
    }

    [Fact]
    public void Low_degree_tables_are_measured_exactly()
    {
        // x -> x^3 is not a bijection on GF(2^8) cleanly in this basis, so use the linear map x -> 2x (degree 1) and a hand-made degree-2 permutation.
        var linear = Enumerable.Range(0, 256).Select(i => (byte)NaiveSBoxReference.Multiply(i, 2)).ToArray();
        Assert.Equal(1, SBoxAnalyzer.AlgebraicDegree(linear));
        Assert.Equal(NaiveSBoxReference.Degree(linear), SBoxAnalyzer.AlgebraicDegree(linear));

        // x^3 has degree 2 (exponent of binary weight 2); it is not a permutation because gcd(3, 255) = 3.
        var cube = Enumerable.Range(0, 256).Select(i => (byte)NaiveSBoxReference.Multiply(NaiveSBoxReference.Multiply(i, i), i)).ToArray();
        Assert.Equal(2, SBoxAnalyzer.AlgebraicDegree(cube));
        Assert.False(SBoxAnalyzer.IsBijective(cube));
    }

    [Fact]
    public void Wrong_table_lengths_are_rejected_everywhere()
    {
        var shortTable = new byte[255];
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.ComputeDdt(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.ComputeWalshSpectrum(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.ComputeLat(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.DifferentialUniformity(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.MaxAbsWalsh(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.Nonlinearity(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.AlgebraicDegree(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.FixedPoints(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.Analyze(shortTable));
        Assert.Throws<ArgumentException>(() => SBoxAnalyzer.WalshHadamard(new int[128]));
    }

    [Fact]
    public void Fast_walsh_hadamard_transform_of_a_delta_and_a_constant()
    {
        var delta = new int[256];
        delta[0] = 1;
        SBoxAnalyzer.WalshHadamard(delta);
        Assert.All(delta, v => Assert.Equal(1, v));

        var constant = Enumerable.Repeat(1, 256).ToArray();
        SBoxAnalyzer.WalshHadamard(constant);
        Assert.Equal(256, constant[0]);
        Assert.All(constant.Skip(1), v => Assert.Equal(0, v));
    }

    [Fact]
    public void Analysis_is_thread_safe_and_deterministic()
    {
        var table = RandomPermutation(9);
        var expected = SBoxAnalyzer.Analyze(table);
        var results = new SBoxMetrics[16];
        Parallel.For(0, results.Length, i => results[i] = SBoxAnalyzer.Analyze(table));

        Assert.All(results, r =>
        {
            Assert.Equal(expected.DifferentialUniformity, r.DifferentialUniformity);
            Assert.Equal(expected.Nonlinearity, r.Nonlinearity);
            Assert.Equal(expected.AlgebraicDegree, r.AlgebraicDegree);
            Assert.Equal(expected.CycleLengths, r.CycleLengths);
        });
    }
}
