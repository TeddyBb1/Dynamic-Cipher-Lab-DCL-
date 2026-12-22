using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// M06 comparative experiment V1..V4 (research, not part of the default suite). Datasets: the 1,000 M03 study seeds, the M04 and M05 holdouts and the M06 holdout
/// (SHA-256("DCL-M06-holdout-v1" || UInt32BE(index)), indices 0..127), all fixed before any V4 optimisation. Nothing is tuned afterwards.
/// Every round layer gets its exact byte-weight branch numbers (differential and, on the transpose, linear), cap 5: a value of 5 means "at least 5 and not above the cap", never more.
/// Reproduce: <c>$env:DCL_RUN_M06_EXPERIMENTS=1; $env:DCL_M06_OUT='docs/crypto/data'; dotnet test -c Release --filter-class "*M06ExperimentTests"</c> from tests/DCL.Cryptography.Tests.
/// </summary>
public sealed class M06ExperimentTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static bool Enabled => Environment.GetEnvironmentVariable("DCL_RUN_M06_EXPERIMENTS") == "1";

    private static byte[] Derive(string label, int index)
    {
        var data = new byte[label.Length + 4];
        Encoding.ASCII.GetBytes(label, data);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(label.Length), (uint)index);
        return SHA256.HashData(data);
    }

    private static readonly (string Name, string Label, int Count)[] Datasets =
    [
        ("study", "DCL-M03-study-v1", 1000),
        ("holdout_m04", "DCL-M04-holdout-v1", 128),
        ("holdout_m05", "DCL-M05-holdout-v1", 128),
        ("holdout_m06", "DCL-M06-holdout-v1", 128),
    ];

    private static (CipherProfile Profile, double Micros, long Bytes, int Blocks) Generate(int version, byte[] seed)
    {
        var watch = Stopwatch.StartNew();
        switch (version)
        {
            case 1:
                {
                    var p = CipherProfileGenerator.Generate(seed, new HmacSha256ByteStream(seed), out var s);
                    return (p, watch.Elapsed.TotalMicroseconds, s.BytesConsumed, s.BlocksProduced);
                }

            case 2:
                {
                    var p = CipherProfileGeneratorV2.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV2), out var s);
                    return (p, watch.Elapsed.TotalMicroseconds, s.BytesConsumed, s.BlocksProduced);
                }

            case 3:
                {
                    var p = CipherProfileGeneratorV3.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV3), out var s);
                    return (p, watch.Elapsed.TotalMicroseconds, s.BytesConsumed, s.BlocksProduced);
                }

            default:
                {
                    var p = CipherProfileGeneratorV4.Generate(seed, new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV4), out var s);
                    return (p, watch.Elapsed.TotalMicroseconds, s.BytesConsumed, s.BlocksProduced);
                }
        }
    }

    [Fact]
    public void Compare_V1_V2_V3_V4_on_study_and_three_holdouts()
    {
        Assert.SkipUnless(Enabled, "Set DCL_RUN_M06_EXPERIMENTS=1 to run the M06 experiments.");
        var dir = Environment.GetEnvironmentVariable("DCL_M06_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m06");
        Directory.CreateDirectory(dir);
        var profileRows = new ConcurrentBag<string>();
        var layerRows = new ConcurrentBag<string>();

        var jobs = (from d in Datasets from i in Enumerable.Range(0, d.Count) from v in Enumerable.Range(1, 4) select (d, i, v)).ToArray();
        Parallel.ForEach(jobs, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount - 1) }, job =>
        {
            var seed = Derive(job.d.Label, job.i);
            var (profile, micros, bytes, blocks) = Generate(job.v, seed);
            var fingerprint = Serializer.ComputeFingerprint(profile);
            var encoded = Serializer.Serialize(profile);
            var roundTrip = Serializer.Deserialize(encoded).Equals(profile) ? 1 : 0;
            var orderSignature = string.Join('-', profile.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))));
            var sboxOk = 0;
            var mdsCount = 0;
            for (var round = 0; round < profile.Rounds.Length; round++)
            {
                var def = profile.Rounds[round];
                var m = SBoxAnalyzer.Analyze(def.Transformations[1].Parameters.AsSpan());
                sboxOk += m.Bijective && m.DifferentialUniformity == 4 && m.Nonlinearity == 112 && m.AlgebraicDegree == 7 ? 1 : 0;
                var matrix = def.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
                var mds = DiffusionAnalyzer.IsMds(matrix);
                mdsCount += mds ? 1 : 0;
                var layer = BinaryLinearMap128.FromRound(def);
                var d = layer.ExactBranchNumber(5);
                var l = layer.Transpose().ExactBranchNumber(5);
                var matrixDiff = DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value;
                var matrixLin = DiffusionAnalyzer.LinearBranchNumber(matrix).Value;
                var rot = def.Transformations.First(t => t.Type == TransformationType.RotateWords32).Parameters.ToArray();
                layerRows.Add(string.Create(Inv, $"{job.v},{job.d.Name},{job.i},{round},{Convert.ToHexString(matrix).ToLowerInvariant()},{(mds ? 1 : 0)},{matrixDiff},{matrixLin},{d.Value},{(d.IsExact ? 1 : 0)},{l.Value},{(l.IsExact ? 1 : 0)},{rot.Count(x => x % 8 != 0)}"));
            }

            profileRows.Add(string.Create(Inv, $"{job.v},{job.d.Name},{job.i},{Convert.ToHexString(seed).ToLowerInvariant()},{fingerprint},{encoded.Length},{roundTrip},{sboxOk},{mdsCount},{orderSignature},{bytes},{blocks},{micros:F1}"));
        });

        var profiles = profileRows.OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var layers = layerRows.OrderBy(x => x, StringComparer.Ordinal).ToArray();
        File.WriteAllText(Path.Combine(dir, "m06_profiles.csv"), "version,dataset,index,seed,fingerprint,profile_bytes,roundtrip_ok,sboxes_ok_of_8,mds_matrices_of_8,order_signature,bytes_consumed,blocks,generate_micros\n" + string.Join('\n', profiles) + "\n");
        File.WriteAllText(Path.Combine(dir, "m06_layers.csv"), "version,dataset,index,round,matrix,mds,matrix_b_diff,matrix_b_lin,layer_b_diff,layer_diff_exact,layer_b_lin,layer_lin_exact,nonaligned_rotations\n" + string.Join('\n', layers) + "\n");

        var summary = new SortedDictionary<string, object>();
        foreach (var v in Enumerable.Range(1, 4))
        {
            foreach (var d in Datasets)
            {
                var rows = layers.Select(r => r.Split(',')).Where(f => f[0] == v.ToString(Inv) && f[1] == d.Name).ToArray();
                var prof = profiles.Select(r => r.Split(',')).Where(f => f[0] == v.ToString(Inv) && f[1] == d.Name).ToArray();
                summary[$"v{v}/{d.Name}"] = new SortedDictionary<string, object>
                {
                    ["profiles"] = prof.Length,
                    ["layers"] = rows.Length,
                    ["layer_b_diff"] = new SortedDictionary<string, int>(rows.GroupBy(f => f[8]).ToDictionary(g => g.Key, g => g.Count())),
                    ["layer_b_lin"] = new SortedDictionary<string, int>(rows.GroupBy(f => f[10]).ToDictionary(g => g.Key, g => g.Count())),
                    ["layers_with_both_5"] = rows.Count(f => f[8] == "5" && f[10] == "5"),
                    ["matrix_b_diff"] = new SortedDictionary<string, int>(rows.GroupBy(f => f[6]).ToDictionary(g => g.Key, g => g.Count())),
                    ["mds_matrices"] = rows.Count(f => f[5] == "1"),
                    ["distinct_matrices"] = rows.Select(f => f[4]).Distinct().Count(),
                    ["distinct_fingerprints"] = prof.Select(f => f[4]).Distinct().Count(),
                    ["distinct_order_signatures"] = prof.Select(f => f[9]).Distinct().Count(),
                    ["roundtrip_failures"] = prof.Count(f => f[6] != "1"),
                    ["profile_bytes_distinct"] = prof.Select(f => f[5]).Distinct().ToArray(),
                    ["sboxes_ok"] = prof.Sum(f => int.Parse(f[7], Inv)),
                    ["mean_bytes_consumed"] = Math.Round(prof.Average(f => double.Parse(f[10], Inv)), 1),
                    ["mean_generate_micros"] = Math.Round(prof.Average(f => double.Parse(f[12], Inv)), 1),
                };
            }
        }

        File.WriteAllText(Path.Combine(dir, "m06_comparison_summary.json"), JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));
        Assert.Equal(Datasets.Sum(d => d.Count) * 4, profiles.Length);
        Assert.Equal(Datasets.Sum(d => d.Count) * 4 * 8, layers.Length);
    }
}
