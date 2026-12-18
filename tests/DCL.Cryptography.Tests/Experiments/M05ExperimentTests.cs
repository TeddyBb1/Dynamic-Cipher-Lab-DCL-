using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// The expensive M05 experiments. They run only when <c>DCL_RUN_M05_EXPERIMENTS=1</c>; the output directory is <c>DCL_M05_OUT</c> (default: a temporary directory).
/// Reproduce: <c>$env:DCL_RUN_M05_EXPERIMENTS=1; $env:DCL_M05_OUT='docs/crypto/data'; dotnet test -c Release --filter-class "*M05ExperimentTests"</c> from tests/DCL.Cryptography.Tests.
/// The analysis code contains no expected distributions. The external reference distributions appear only in the assertions at the end of the study test.
/// The matrix-method comparison is research only and is not part of the frozen V3 generator.
/// </summary>
public sealed class M05ExperimentTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private const string Skip = "Set DCL_RUN_M05_EXPERIMENTS=1 to run the M05 experiments.";

    private static bool Enabled => Environment.GetEnvironmentVariable("DCL_RUN_M05_EXPERIMENTS") == "1";

    private static byte[] Derive(string label, int index)
    {
        var data = new byte[label.Length + 4];
        Encoding.ASCII.GetBytes(label, data);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(label.Length), (uint)index);
        return SHA256.HashData(data);
    }

    private static byte[] StudySeed(int i) => Derive("DCL-M03-study-v1", i);

    private static byte[] M04HoldoutSeed(int i) => Derive("DCL-M04-holdout-v1", i);

    private static byte[] M05HoldoutSeed(int i) => Derive("DCL-M05-holdout-v1", i);

    private static string OutDir()
    {
        var dir = Environment.GetEnvironmentVariable("DCL_M05_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m05");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static double Micros(long ticks) => ticks * 1_000_000.0 / Stopwatch.Frequency;

    private sealed record Row(int Version, int Index, byte[] Seed, CipherProfile Profile, double GenerateMicros, int[] Rejections, int Blocks, long Bytes);

    private static Row Generate(int version, int index, byte[] seed)
    {
        var watch = Stopwatch.StartNew();
        switch (version)
        {
            case 1:
                {
                    var p = CipherProfileGenerator.Generate(seed, new HmacSha256ByteStream(seed), out var s);
                    watch.Stop();
                    return new Row(1, index, seed, p, Micros(watch.ElapsedTicks), [s.SubstitutionRejections, s.PermutationRejections, s.RotationRejections, s.MatrixRejections, 0], s.BlocksProduced, s.BytesConsumed);
                }

            case 2:
                {
                    var p = CipherProfileGeneratorV2.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV2), out var s);
                    watch.Stop();
                    return new Row(2, index, seed, p, Micros(watch.ElapsedTicks), [s.PermutationRejections, s.RotationRejections, s.MixingMatrixRejections, s.MatrixARejections, s.MatrixBRejections], s.BlocksProduced, s.BytesConsumed);
                }

            default:
                {
                    var p = CipherProfileGeneratorV3.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV3), out var s);
                    watch.Stop();
                    return new Row(3, index, seed, p, Micros(watch.ElapsedTicks), [s.PermutationRejections, s.RotationRejections, 0, s.MatrixARejections, s.MatrixBRejections], s.BlocksProduced, s.BytesConsumed);
                }
        }
    }

    private static string OrderSignature(CipherProfile p) =>
        string.Join('-', p.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))));

    private static byte[] MixingMatrix(RoundDefinition r) =>
        r.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();

    private static Dictionary<string, object> Stats(IReadOnlyList<double> values)
    {
        var v = values.Order().ToArray();
        return new Dictionary<string, object>
        {
            ["count"] = v.Length,
            ["mean_us"] = Math.Round(v.Average(), 1),
            ["median_us"] = Math.Round(v[v.Length / 2], 1),
            ["p95_us"] = Math.Round(v[(int)(v.Length * 0.95)], 1),
            ["max_us"] = Math.Round(v[^1], 1),
        };
    }

    private static SortedDictionary<string, int> Histogram(IEnumerable<int> values) =>
        new(values.GroupBy(x => x).ToDictionary(g => g.Key.ToString(Inv).PadLeft(4, '0'), g => g.Count()));

    private static int RoundTripFailures(CipherProfile profile)
    {
        var failures = 0;
        var encoded = Serializer.Serialize(profile);
        failures += encoded.Length == 2505 ? 0 : 1;
        failures += Serializer.Deserialize(encoded).Equals(profile) ? 0 : 1;
        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        for (var k = 0; k < 3; k++)
        {
            var original = new byte[16];
            for (var i = 0; i < 16; i++)
            {
                original[i] = (byte)((i * (k + 3)) + (k * 41));
            }

            var state = (byte[])original.Clone();
            pipeline.Forward(state);
            pipeline.Inverse(state);
            failures += state.AsSpan().SequenceEqual(original) ? 0 : 1;
        }

        return failures;
    }

    private static void WriteJson(string file, object value) =>
        File.WriteAllText(Path.Combine(OutDir(), file), JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }) + "\n");

    private static Dictionary<string, object> RunStudy(string name, Func<int, byte[]> seedOf, int count, string[] commands)
    {
        var dir = OutDir();
        var perSeed = new StringBuilder("version,index,seed,fingerprint,descriptor_fingerprint_v0,order_signature,bytes,generate_us,rej_c1,rej_c2,rej_c3,rej_c4,rej_c5,stream_blocks,stream_bytes,roundtrip_failures\n");
        var perMatrix = new StringBuilder("version,index,round,matrix,mds,b_diff,b_linear\n");
        var perSbox = new StringBuilder("version,index,round,bijective,delta,nl,degree,table_sha256\n");
        var summary = new Dictionary<string, object> { ["study"] = name, ["seed_count"] = count, ["commands"] = commands };

        foreach (var version in new[] { 1, 2, 3 })
        {
            for (var w = 0; w < 3; w++)
            {
                _ = Generate(version, 0, seedOf(0));
            }

            var rows = Enumerable.Range(0, count).Select(i => Generate(version, i, seedOf(i))).ToList();
            var bDiff = new List<int>();
            var bLin = new List<int>();
            var deltas = new List<int>();
            var nls = new List<int>();
            var degrees = new List<int>();
            var matrices = new HashSet<string>();
            var tables = new HashSet<string>();
            var mds = 0;
            var notBijective = 0;
            var roundTripFailures = 0;

            foreach (var row in rows)
            {
                var failures = RoundTripFailures(row.Profile);
                roundTripFailures += failures;
                var encoded = Serializer.Serialize(row.Profile);
                var descriptorOnly = Serializer.ComputeFingerprint(new CipherProfile(0, [], row.Profile.Rounds.ToArray()));
                perSeed.Append(Inv, $"{version},{row.Index},{Hex(row.Seed)},{Serializer.ComputeFingerprint(row.Profile)},{descriptorOnly},{OrderSignature(row.Profile)},{encoded.Length},{row.GenerateMicros.ToString("F1", Inv)},{string.Join(',', row.Rejections)},{row.Blocks},{row.Bytes},{failures}\n");

                for (var r = 0; r < row.Profile.Rounds.Length; r++)
                {
                    var matrix = MixingMatrix(row.Profile.Rounds[r]);
                    var isMds = DiffusionAnalyzer.IsMds(matrix);
                    var d = DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value;
                    var l = DiffusionAnalyzer.LinearBranchNumber(matrix).Value;
                    bDiff.Add(d);
                    bLin.Add(l);
                    mds += isMds ? 1 : 0;
                    matrices.Add(Hex(matrix));
                    perMatrix.Append(Inv, $"{version},{row.Index},{r},{Hex(matrix)},{(isMds ? 1 : 0)},{d},{l}\n");

                    var table = row.Profile.Rounds[r].Transformations[1].Parameters.ToArray();
                    var m = SBoxAnalyzer.Analyze(table);
                    var digest = Hex(SHA256.HashData(table));
                    tables.Add(digest);
                    deltas.Add(m.DifferentialUniformity);
                    nls.Add(m.Nonlinearity);
                    degrees.Add(m.AlgebraicDegree);
                    notBijective += m.Bijective ? 0 : 1;
                    perSbox.Append(Inv, $"{version},{row.Index},{r},{(m.Bijective ? 1 : 0)},{m.DifferentialUniformity},{m.Nonlinearity},{m.AlgebraicDegree},{digest}\n");
                }
            }

            summary[$"v{version}"] = new Dictionary<string, object>
            {
                ["profiles"] = rows.Count,
                ["mixing_matrices"] = bDiff.Count,
                ["branch_number_differential"] = Histogram(bDiff),
                ["branch_number_linear"] = Histogram(bLin),
                ["mds_count"] = mds,
                ["mds_acceptance_rate"] = Math.Round(mds / (double)bDiff.Count, 6),
                ["distinct_mixing_matrices"] = matrices.Count,
                ["distinct_substitution_tables"] = tables.Count,
                ["distinct_descriptor_sequences_without_seed"] = rows.Select(r => Serializer.ComputeFingerprint(new CipherProfile(0, [], r.Profile.Rounds.ToArray()))).Distinct().Count(),
                ["distinct_full_fingerprints"] = rows.Select(r => Serializer.ComputeFingerprint(r.Profile)).Distinct().Count(),
                ["distinct_order_signatures"] = rows.Select(r => OrderSignature(r.Profile)).Distinct().Count(),
                ["serialized_size_bytes"] = rows.Select(r => Serializer.Serialize(r.Profile).Length).Distinct().Order().ToArray(),
                ["sboxes"] = deltas.Count,
                ["not_bijective"] = notBijective,
                ["differential_uniformity"] = Histogram(deltas),
                ["nonlinearity"] = Histogram(nls),
                ["algebraic_degree"] = Histogram(degrees),
                ["stream_blocks_mean"] = Math.Round(rows.Average(r => r.Blocks), 2),
                ["stream_blocks_max"] = rows.Max(r => r.Blocks),
                ["stream_bytes_mean"] = Math.Round(rows.Average(r => (double)r.Bytes), 1),
                ["stream_bytes_max"] = rows.Max(r => r.Bytes),
                ["generate_latency"] = Stats(rows.Select(r => r.GenerateMicros).ToList()),
                ["roundtrip_failures"] = roundTripFailures,
            };
        }

        File.WriteAllText(Path.Combine(dir, $"m05_{name}_per_seed.csv"), perSeed.ToString());
        File.WriteAllText(Path.Combine(dir, $"m05_{name}_per_matrix.csv"), perMatrix.ToString());
        File.WriteAllText(Path.Combine(dir, $"m05_{name}_per_sbox.csv"), perSbox.ToString());
        return summary;
    }

    private static string[] Commands(string filter) =>
    [
        "cd tests/DCL.Cryptography.Tests",
        "$env:DCL_RUN_M05_EXPERIMENTS='1'; $env:DCL_M05_OUT=(Resolve-Path ../../docs/crypto/data).Path",
        $"dotnet test -c Release --filter-method \"*{filter}*\"",
    ];

    [Fact]
    public void Study_1000_M03_seeds_V1_V2_V3()
    {
        Assert.SkipUnless(Enabled, Skip);
        var summary = RunStudy("study", StudySeed, 1000, Commands("Study_1000"));
        WriteJson("m05_study_summary.json", summary);

        // External reference results, obtained independently in Python before this study ran. Compared here only; the analysis never reads them.
        var v1 = (Dictionary<string, object>)summary["v1"];
        var v2 = (Dictionary<string, object>)summary["v2"];
        var v3 = (Dictionary<string, object>)summary["v3"];
        Assert.Equal(new SortedDictionary<string, int> { ["0003"] = 7, ["0004"] = 1860, ["0005"] = 6133 }, (SortedDictionary<string, int>)v1["branch_number_differential"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0003"] = 6, ["0004"] = 1865, ["0005"] = 6129 }, (SortedDictionary<string, int>)v2["branch_number_differential"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0005"] = 8000 }, (SortedDictionary<string, int>)v3["branch_number_differential"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0005"] = 8000 }, (SortedDictionary<string, int>)v3["branch_number_linear"]);
        Assert.Equal(8000, v3["mds_count"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0004"] = 8000 }, (SortedDictionary<string, int>)v3["differential_uniformity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0112"] = 8000 }, (SortedDictionary<string, int>)v3["nonlinearity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0007"] = 8000 }, (SortedDictionary<string, int>)v3["algebraic_degree"]);
        Assert.Equal(0, v3["not_bijective"]);
        Assert.Equal(0, v1["roundtrip_failures"]);
        Assert.Equal(0, v2["roundtrip_failures"]);
        Assert.Equal(0, v3["roundtrip_failures"]);
    }

    [Fact]
    public void Holdout_128_seeds_M04_regression_and_M05_holdout_with_no_tuning()
    {
        Assert.SkipUnless(Enabled, Skip);
        var m04 = RunStudy("holdout_m04", M04HoldoutSeed, 128, Commands("Holdout_128"));
        WriteJson("m05_holdout_m04_summary.json", m04);
        var m05 = RunStudy("holdout_m05", M05HoldoutSeed, 128, Commands("Holdout_128"));
        WriteJson("m05_holdout_m05_summary.json", m05);

        foreach (var summary in new[] { m04, m05 })
        {
            var v3 = (Dictionary<string, object>)summary["v3"];
            Assert.Equal(new SortedDictionary<string, int> { ["0005"] = 1024 }, (SortedDictionary<string, int>)v3["branch_number_differential"]);
            Assert.Equal(new SortedDictionary<string, int> { ["0005"] = 1024 }, (SortedDictionary<string, int>)v3["branch_number_linear"]);
            Assert.Equal(new SortedDictionary<string, int> { ["0004"] = 1024 }, (SortedDictionary<string, int>)v3["differential_uniformity"]);
            Assert.Equal(new SortedDictionary<string, int> { ["0112"] = 1024 }, (SortedDictionary<string, int>)v3["nonlinearity"]);
            Assert.Equal(new SortedDictionary<string, int> { ["0007"] = 1024 }, (SortedDictionary<string, int>)v3["algebraic_degree"]);
            foreach (var key in new[] { "v1", "v2", "v3" })
            {
                Assert.Equal(0, ((Dictionary<string, object>)summary[key])["roundtrip_failures"]);
            }
        }

        // M04 regression: V1 and V2 fingerprints of the M04 holdout equal those recorded by M04 (when that data is available).
        var m04File = Environment.GetEnvironmentVariable("DCL_M04_DATA");
        if (m04File is not null && File.Exists(m04File))
        {
            var recorded = File.ReadLines(m04File).Skip(1).Select(l => l.Split(',')).ToDictionary(c => (c[0], c[1]), c => c[3]);
            var current = File.ReadLines(Path.Combine(OutDir(), "m05_holdout_m04_per_seed.csv")).Skip(1).Select(l => l.Split(',')).Where(c => c[0] != "3").ToList();
            Assert.Equal(256, current.Count);
            Assert.All(current, c => Assert.Equal(recorded[(c[0], c[1])], c[3]));
        }
    }

    private static ushort[] BooleanProduct(ushort[] later, ushort[] earlier)
    {
        // Potential dependency of output byte i of the composition on input byte j: exists k with later[i] has k and earlier[k] has j.
        var result = new ushort[16];
        for (var i = 0; i < 16; i++)
        {
            for (var k = 0; k < 16; k++)
            {
                if (((later[i] >> k) & 1) != 0)
                {
                    result[i] |= earlier[k];
                }
            }
        }

        return result;
    }

    [Fact]
    public void Whole_round_diffusion_of_sampled_profiles()
    {
        Assert.SkipUnless(Enabled, Skip);
        const int samples = 10;
        const int cap = 5;
        var csv = new StringBuilder("version,index,round,invertible,bit_dependency_count,byte_dependency_density,single_byte_min_forward,single_byte_min_transpose,min_forward,min_transpose,exact_branch_diff,exact_diff_is_exact,exact_branch_lin,exact_lin_is_exact,mix_branch_diff,mix_branch_lin,seconds\n");
        var summary = new Dictionary<string, object> { ["cap"] = cap, ["sampled_seeds"] = samples, ["pair_count_up_to_cap"] = BinaryLinearMap128.PairCount(cap) };
        foreach (var version in new[] { 1, 2, 3 })
        {
            var diffValues = new List<int>();
            var linValues = new List<int>();
            var notExact = 0;
            var fullPotential = new List<int>();
            var activeBounds = new List<int>();
            var lowerBoundCount = 0;
            var invertibleAll = true;
            for (var index = 0; index < samples; index++)
            {
                var profile = Generate(version, index, StudySeed(index)).Profile;
                var maps = profile.Rounds.Select(BinaryLinearMap128.FromRound).ToArray();
                var potential = Enumerable.Range(0, 16).Select(i => (ushort)(1 << i)).ToArray();
                var firstFull = 0;
                var bound = 0;
                for (var r = 0; r < maps.Length; r++)
                {
                    var watch = Stopwatch.StartNew();
                    var map = maps[r];
                    invertibleAll &= map.IsInvertible;
                    var dep = map.ByteDependency();
                    var density = dep.Sum(d => int.PopCount(d)) / 256.0;
                    var fwd = map.SingleByteMinimumWeights();
                    var tr = map.Transpose();
                    var bwd = tr.SingleByteMinimumWeights();
                    var diff = map.ExactBranchNumber(cap);
                    var lin = tr.ExactBranchNumber(cap);
                    var matrix = MixingMatrix(profile.Rounds[r]);
                    watch.Stop();
                    diffValues.Add(diff.Value);
                    linValues.Add(lin.Value);
                    notExact += (diff.IsExact ? 0 : 1) + (lin.IsExact ? 0 : 1);
                    if (r % 2 == 0 && r < 7)
                    {
                        bound += diff.Value; // rounds 1,3,5,7: sound lower bound on active S-boxes (two-round lemma); a non-exact value cap+1 is itself a lower bound
                    }

                    potential = BooleanProduct(dep, potential);
                    if (firstFull == 0 && potential.All(p => p == 0xFFFF))
                    {
                        firstFull = r + 1;
                    }

                    csv.Append(Inv, $"{version},{index},{r},{(map.IsInvertible ? 1 : 0)},{map.BitDependencyCount},{density.ToString("F4", Inv)},{string.Join(';', fwd)},{string.Join(';', bwd)},{fwd.Min()},{bwd.Min()},{diff.Value},{(diff.IsExact ? 1 : 0)},{lin.Value},{(lin.IsExact ? 1 : 0)},{DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value},{DiffusionAnalyzer.LinearBranchNumber(matrix).Value},{watch.Elapsed.TotalSeconds.ToString("F2", Inv)}\n");
                }

                fullPotential.Add(firstFull);
                activeBounds.Add(bound);
                lowerBoundCount += bound;
            }

            summary[$"v{version}"] = new Dictionary<string, object>
            {
                ["all_layers_invertible"] = invertibleAll,
                ["exact_branch_differential_distribution"] = Histogram(diffValues),
                ["exact_branch_linear_distribution"] = Histogram(linValues),
                ["results_that_are_only_lower_bounds"] = notExact,
                ["first_round_with_full_potential_byte_dependency"] = Histogram(fullPotential),
                ["sound_active_sbox_lower_bound_8_rounds_differential"] = Histogram(activeBounds),
            };
        }

        File.WriteAllText(Path.Combine(OutDir(), "m05_wholeround.csv"), csv.ToString());
        WriteJson("m05_wholeround_summary.json", summary);
    }

    private static int BoundedAttempts(IByteSource source, int bytesPerCandidate, Func<byte[], bool> accept, out byte[] result, out bool exhausted)
    {
        var candidate = new byte[bytesPerCandidate];
        for (var attempt = 1; attempt <= ProfileParts.MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < candidate.Length; i++)
            {
                candidate[i] = source.Next();
            }

            if (accept(candidate))
            {
                result = candidate;
                exhausted = false;
                return attempt;
            }
        }

        result = candidate;
        exhausted = true;
        return ProfileParts.MaxCandidateAttempts;
    }

    /// <summary>Research comparison, not part of the frozen generator: Cauchy construction versus unconstrained invertible draws versus bounded random-MDS filtering.</summary>
    [Fact]
    public void Matrix_construction_methods_cauchy_versus_unconstrained_versus_bounded_mds_filter()
    {
        Assert.SkipUnless(Enabled, Skip);
        var csv = new StringBuilder("method,seed_index,round,attempts,bytes,exhausted,mds,b_diff,b_linear\n");
        var summary = new Dictionary<string, object>();
        foreach (var method in new[] { "cauchy", "unconstrained_invertible", "bounded_mds_filter" })
        {
            var attempts = new List<int>();
            var bytes = new List<long>();
            var bDiff = new List<int>();
            var bLin = new List<int>();
            var micros = new List<double>();
            var exhausted = 0;
            var mds = 0;
            for (var i = 0; i < 1000; i++)
            {
                var seed = StudySeed(i);
                var source = new HmacSha256ByteStream(seed, Encoding.ASCII.GetBytes($"DCL-M05-research/{method}"));
                for (var r = 0; r < 8; r++)
                {
                    var before = source.BytesConsumed;
                    var watch = Stopwatch.StartNew();
                    byte[] matrix;
                    var tries = 1;
                    var failed = false;
                    switch (method)
                    {
                        case "cauchy":
                            matrix = new byte[16];
                            CauchyMatrix.Draw(source, matrix);
                            break;
                        case "unconstrained_invertible":
                            tries = BoundedAttempts(source, 16, c => ProfileValidator.CheckMatrix(c, "m") is null, out matrix, out failed);
                            break;
                        default:
                            tries = BoundedAttempts(source, 16, c => Gf256Matrix.Rank(c, 4, 4) == 4 && DiffusionAnalyzer.IsMds(c), out matrix, out failed);
                            break;
                    }

                    watch.Stop();
                    micros.Add(Micros(watch.ElapsedTicks));
                    attempts.Add(tries);
                    bytes.Add(source.BytesConsumed - before);
                    exhausted += failed ? 1 : 0;
                    if (failed || Gf256Matrix.Rank(matrix, 4, 4) != 4)
                    {
                        csv.Append(Inv, $"{method},{i},{r},{tries},{source.BytesConsumed - before},{(failed ? 1 : 0)},0,0,0\n");
                        continue;
                    }

                    var isMds = DiffusionAnalyzer.IsMds(matrix);
                    var d = DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value;
                    var l = DiffusionAnalyzer.LinearBranchNumber(matrix).Value;
                    mds += isMds ? 1 : 0;
                    bDiff.Add(d);
                    bLin.Add(l);
                    csv.Append(Inv, $"{method},{i},{r},{tries},{source.BytesConsumed - before},0,{(isMds ? 1 : 0)},{d},{l}\n");
                }
            }

            summary[method] = new Dictionary<string, object>
            {
                ["matrices"] = attempts.Count,
                ["cap_exhausted"] = exhausted,
                ["mds_count"] = mds,
                ["branch_number_differential"] = Histogram(bDiff),
                ["branch_number_linear"] = Histogram(bLin),
                ["mean_attempts"] = Math.Round(attempts.Average(), 4),
                ["max_attempts"] = attempts.Max(),
                ["mean_bytes_per_matrix"] = Math.Round(bytes.Average(), 3),
                ["latency"] = Stats(micros),
                ["rejection_rate_of_candidates"] = Math.Round(1 - (attempts.Count / (double)attempts.Sum()), 6),
            };
        }

        File.WriteAllText(Path.Combine(OutDir(), "m05_matrix_methods.csv"), csv.ToString());
        WriteJson("m05_matrix_methods_summary.json", summary);
        Assert.Equal(8000, ((Dictionary<string, object>)summary["cauchy"])["mds_count"]);
    }
}
