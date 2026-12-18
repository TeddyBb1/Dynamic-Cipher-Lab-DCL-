using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// The expensive M04 experiments. They run only when <c>DCL_RUN_M04_EXPERIMENTS=1</c>; the output directory is <c>DCL_M04_OUT</c> (default: a temporary directory).
/// Reproduce: <c>$env:DCL_RUN_M04_EXPERIMENTS=1; $env:DCL_M04_OUT='docs/crypto/data'; dotnet test -c Release --filter-class "*M04ExperimentTests"</c> from tests/DCL.Cryptography.Tests.
/// The analysis code contains no expected distributions. The external reference distributions appear only in the assertions at the end of the study test.
/// </summary>
public sealed class M04ExperimentTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static byte[] StudySeed(int index) => Derive("DCL-M03-study-v1", index);

    private static byte[] HoldoutSeed(int index) => Derive("DCL-M04-holdout-v1", index);

    private static byte[] Derive(string label, int index)
    {
        var data = new byte[label.Length + 4];
        Encoding.ASCII.GetBytes(label, data);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(label.Length), (uint)index);
        return SHA256.HashData(data);
    }

    private static string OutDir()
    {
        var dir = Environment.GetEnvironmentVariable("DCL_M04_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m04");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static double Micros(long ticks) => ticks * 1_000_000.0 / Stopwatch.Frequency;

    private sealed record Row(int Version, int Index, byte[] Seed, CipherProfile Profile, double GenerateMicros, int[] Rejections, int Blocks);

    private static Row GenerateV1(int index, byte[] seed)
    {
        var watch = Stopwatch.StartNew();
        var profile = CipherProfileGenerator.Generate(seed, new HmacSha256ByteStream(seed), out var s);
        watch.Stop();
        return new Row(1, index, seed, profile, Micros(watch.ElapsedTicks), [s.SubstitutionRejections, s.PermutationRejections, s.RotationRejections, s.MatrixRejections, 0], s.BlocksProduced);
    }

    private static Row GenerateV2(int index, byte[] seed)
    {
        var watch = Stopwatch.StartNew();
        var profile = CipherProfileGeneratorV2.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV2), out var s);
        watch.Stop();
        return new Row(2, index, seed, profile, Micros(watch.ElapsedTicks), [s.PermutationRejections, s.RotationRejections, s.MixingMatrixRejections, s.MatrixARejections, s.MatrixBRejections], s.BlocksProduced);
    }

    private static string OrderSignature(CipherProfile p) =>
        string.Join('-', p.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))));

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

    /// <summary>Serializes, deserializes, builds the pipeline and checks reversibility on three states. Returns the number of failed checks.</summary>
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

    private sealed record StudyOutcome(Dictionary<string, object> Summary, List<int> Deltas, List<int> Nls, Dictionary<string, SortedDictionary<string, int>> V1Hists);

    private static Dictionary<string, object> RunStudy(string name, Func<int, byte[]> seedOf, int count, string[] seedCommands)
    {
        var dir = OutDir();
        var perSeed = new StringBuilder("version,index,seed,fingerprint,descriptor_fingerprint_v0,order_signature,bytes,generate_us,rej_c1,rej_c2,rej_c3,rej_c4,rej_c5,stream_blocks,roundtrip_failures\n");
        var perSbox = new StringBuilder("version,index,round,bijective,delta,nl,degree,fixed_points,cycle_count,table_sha256,analysis_us\n");
        var summary = new Dictionary<string, object>
        {
            ["study"] = name,
            ["seed_count"] = count,
            ["seed_commands"] = seedCommands,
        };

        foreach (var version in new[] { 1, 2 })
        {
            // Warm-up so that JIT time is not attributed to the first measured seed.
            for (var w = 0; w < 3; w++)
            {
                _ = version == 1 ? GenerateV1(0, seedOf(0)) : GenerateV2(0, seedOf(0));
                _ = SBoxAnalyzer.Analyze(AesSBox.Table);
            }

            var rows = Enumerable.Range(0, count).Select(i => version == 1 ? GenerateV1(i, seedOf(i)) : GenerateV2(i, seedOf(i))).ToList();
            var analysisMicros = new List<double>();
            var deltas = new List<int>();
            var nls = new List<int>();
            var degrees = new List<int>();
            var fixedPoints = new List<int>();
            var tables = new HashSet<string>();
            var weakest = 0;
            var both = 0;
            var notBijective = 0;
            var roundTripFailures = 0;

            foreach (var row in rows)
            {
                var failures = RoundTripFailures(row.Profile);
                roundTripFailures += failures;
                var encoded = Serializer.Serialize(row.Profile);
                var descriptorOnly = Serializer.ComputeFingerprint(new CipherProfile(0, [], row.Profile.Rounds.ToArray()));
                perSeed.Append(CultureInfo.InvariantCulture, $"{version},{row.Index},{Hex(row.Seed)},{Serializer.ComputeFingerprint(row.Profile)},{descriptorOnly},{OrderSignature(row.Profile)},{encoded.Length},{row.GenerateMicros.ToString("F1", Inv)},{string.Join(',', row.Rejections)},{row.Blocks},{failures}\n");

                for (var r = 0; r < row.Profile.Rounds.Length; r++)
                {
                    var table = row.Profile.Rounds[r].Transformations[1].Parameters.ToArray();
                    var watch = Stopwatch.StartNew();
                    var m = SBoxAnalyzer.Analyze(table);
                    watch.Stop();
                    var us = Micros(watch.ElapsedTicks);
                    analysisMicros.Add(us);
                    var digest = Hex(SHA256.HashData(table));
                    tables.Add(digest);
                    deltas.Add(m.DifferentialUniformity);
                    nls.Add(m.Nonlinearity);
                    degrees.Add(m.AlgebraicDegree);
                    fixedPoints.Add(m.FixedPoints);
                    notBijective += m.Bijective ? 0 : 1;
                    both += m.DifferentialUniformity <= 4 && m.Nonlinearity >= 112 ? 1 : 0;
                    weakest = Math.Max(weakest, m.DifferentialUniformity);
                    perSbox.Append(CultureInfo.InvariantCulture, $"{version},{row.Index},{r},{(m.Bijective ? 1 : 0)},{m.DifferentialUniformity},{m.Nonlinearity},{m.AlgebraicDegree},{m.FixedPoints},{m.CycleLengths.Length},{digest},{us.ToString("F1", Inv)}\n");
                }
            }

            summary[$"v{version}"] = new Dictionary<string, object>
            {
                ["profiles"] = rows.Count,
                ["sboxes"] = deltas.Count,
                ["not_bijective"] = notBijective,
                ["differential_uniformity"] = Histogram(deltas),
                ["nonlinearity"] = Histogram(nls),
                ["algebraic_degree"] = Histogram(degrees),
                ["fixed_points"] = Histogram(fixedPoints),
                ["sboxes_with_delta_le_4_and_nl_ge_112"] = both,
                ["worst_differential_uniformity"] = weakest,
                ["distinct_substitution_tables"] = tables.Count,
                ["distinct_descriptor_sequences_without_seed"] = rows.Select(r => Serializer.ComputeFingerprint(new CipherProfile(0, [], r.Profile.Rounds.ToArray()))).Distinct().Count(),
                ["distinct_full_fingerprints"] = rows.Select(r => Serializer.ComputeFingerprint(r.Profile)).Distinct().Count(),
                ["distinct_order_signatures"] = rows.Select(r => OrderSignature(r.Profile)).Distinct().Count(),
                ["serialized_size_bytes"] = rows.Select(r => Serializer.Serialize(r.Profile).Length).Distinct().Order().ToArray(),
                ["rejections_total"] = version == 1
                    ? new Dictionary<string, int> { ["substitution"] = rows.Sum(r => r.Rejections[0]), ["permutation"] = rows.Sum(r => r.Rejections[1]), ["rotation"] = rows.Sum(r => r.Rejections[2]), ["matrix"] = rows.Sum(r => r.Rejections[3]) }
                    : new Dictionary<string, int> { ["permutation"] = rows.Sum(r => r.Rejections[0]), ["rotation"] = rows.Sum(r => r.Rejections[1]), ["mixing_matrix"] = rows.Sum(r => r.Rejections[2]), ["binary_matrix_a"] = rows.Sum(r => r.Rejections[3]), ["binary_matrix_b"] = rows.Sum(r => r.Rejections[4]) },
                ["max_candidate_rejections_single_draw_bound"] = ProfileParts.MaxCandidateAttempts,
                ["stream_blocks_max"] = rows.Max(r => r.Blocks),
                ["stream_blocks_mean"] = Math.Round(rows.Average(r => r.Blocks), 2),
                ["generate_latency"] = Stats(rows.Select(r => r.GenerateMicros).ToList()),
                ["analysis_latency_per_sbox"] = Stats(analysisMicros),
                ["roundtrip_failures"] = roundTripFailures,
            };
        }

        File.WriteAllText(Path.Combine(dir, $"m04_{name}_per_seed.csv"), perSeed.ToString());
        File.WriteAllText(Path.Combine(dir, $"m04_{name}_per_sbox.csv"), perSbox.ToString());
        return summary;
    }

    private static string[] Commands(string study) =>
    [
        "cd tests/DCL.Cryptography.Tests",
        "$env:DCL_RUN_M04_EXPERIMENTS='1'; $env:DCL_M04_OUT=(Resolve-Path ../../docs/crypto/data).Path",
        $"dotnet test -c Release --filter-method \"*{study}*\"",
    ];

    private static void Controls()
    {
        var identity = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        var swapped = (byte[])identity.Clone();
        (swapped[0], swapped[1]) = (swapped[1], swapped[0]);
        var csv = new StringBuilder("control,bijective,delta,nl,degree,fixed_points,cycle_count\n");
        foreach (var (name, table) in new[] { ("aes", AesSBox.Table.ToArray()), ("identity", identity), ("identity_swap_0_1", swapped) })
        {
            var m = SBoxAnalyzer.Analyze(table);
            csv.Append(CultureInfo.InvariantCulture, $"{name},{(m.Bijective ? 1 : 0)},{m.DifferentialUniformity},{m.Nonlinearity},{m.AlgebraicDegree},{m.FixedPoints},{m.CycleLengths.Length}\n");
        }

        File.WriteAllText(Path.Combine(OutDir(), "m04_controls.csv"), csv.ToString());
    }

    private static void WriteJson(string file, object value) =>
        File.WriteAllText(Path.Combine(OutDir(), file), JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }) + "\n");

    [Fact]
    public void Study_1000_M03_seeds_V1_and_V2()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("DCL_RUN_M04_EXPERIMENTS") == "1", "Set DCL_RUN_M04_EXPERIMENTS=1 to run the M04 experiments.");
        Controls();
        var summary = RunStudy("study", StudySeed, 1000, Commands("Study_1000"));
        WriteJson("m04_study_summary.json", summary);

        // External reference results (obtained independently in Python before this study ran). Compared here only; the analysis never reads them.
        var v1 = (Dictionary<string, object>)summary["v1"];
        Assert.Equal(new SortedDictionary<string, int> { ["0010"] = 3241, ["0012"] = 4244, ["0014"] = 485, ["0016"] = 28, ["0018"] = 2 }, (SortedDictionary<string, int>)v1["differential_uniformity"]);
        Assert.Equal(
            new SortedDictionary<string, int> { ["0080"] = 1, ["0082"] = 4, ["0084"] = 22, ["0086"] = 87, ["0088"] = 340, ["0090"] = 1030, ["0092"] = 2501, ["0094"] = 3074, ["0096"] = 925, ["0098"] = 16 },
            (SortedDictionary<string, int>)v1["nonlinearity"]);
        Assert.Equal(0, v1["sboxes_with_delta_le_4_and_nl_ge_112"]);

        var v2 = (Dictionary<string, object>)summary["v2"];
        Assert.Equal(new SortedDictionary<string, int> { ["0004"] = 8000 }, (SortedDictionary<string, int>)v2["differential_uniformity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0112"] = 8000 }, (SortedDictionary<string, int>)v2["nonlinearity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0007"] = 8000 }, (SortedDictionary<string, int>)v2["algebraic_degree"]);
        Assert.Equal(8000, v2["sboxes_with_delta_le_4_and_nl_ge_112"]);
        Assert.Equal(0, v2["not_bijective"]);
        Assert.Equal(0, v2["roundtrip_failures"]);
        Assert.Equal(0, v1["roundtrip_failures"]);
    }

    [Fact]
    public void Holdout_128_seeds_V1_and_V2_with_no_tuning()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("DCL_RUN_M04_EXPERIMENTS") == "1", "Set DCL_RUN_M04_EXPERIMENTS=1 to run the M04 experiments.");
        var summary = RunStudy("holdout", HoldoutSeed, 128, Commands("Holdout_128"));
        WriteJson("m04_holdout_summary.json", summary);

        // The affine construction was fixed before this study; the only claim checked is that the mathematical invariants hold on unseen seeds.
        var v2 = (Dictionary<string, object>)summary["v2"];
        Assert.Equal(new SortedDictionary<string, int> { ["0004"] = 1024 }, (SortedDictionary<string, int>)v2["differential_uniformity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0112"] = 1024 }, (SortedDictionary<string, int>)v2["nonlinearity"]);
        Assert.Equal(new SortedDictionary<string, int> { ["0007"] = 1024 }, (SortedDictionary<string, int>)v2["algebraic_degree"]);
        Assert.Equal(0, v2["roundtrip_failures"]);
    }
}
