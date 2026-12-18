using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Generation;

/// <summary>
/// M03 structural diversity study over 1,000 deterministic seeds. It checks the invariants and records observations; it measures
/// no security property. When the environment variable DCL_M03_EXPORT_DIR names a directory, the data are written there.
/// </summary>
public sealed class DiversityStudyTests
{
    private const int SeedCount = 1_000;
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();

    internal static byte[] StudySeed(int i)
    {
        var data = Encoding.ASCII.GetBytes("DCL-M03-study-v1").Concat(new byte[] { (byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)i }).ToArray();
        return SHA256.HashData(data);
    }

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private sealed record Row(int Index, string Seed, string Fingerprint, string DescriptorFingerprint, string OrderSignature, int Bytes, double Microseconds, GenerationStatistics Stats);

    [Fact]
    public void Study_of_1000_deterministic_seeds_satisfies_every_invariant_and_records_the_observations()
    {
        // Warm-up outside the measurement.
        for (var i = 0; i < 20; i++)
        {
            CipherProfileGenerator.Generate(StudySeed(i));
        }

        var rows = new List<Row>(SeedCount);
        var orderCounts = new int[8, 6];
        var orderIndex = new Dictionary<string, int>
        {
            ["234"] = 0,
            ["243"] = 1,
            ["324"] = 2,
            ["342"] = 3,
            ["423"] = 4,
            ["432"] = 5,
        };
        var subs = new HashSet<string>();
        var perms = new HashSet<string>();
        var rots = new HashSet<string>();
        var mats = new HashSet<string>();
        long totalSub = 0, totalPerm = 0, totalRot = 0, totalMat = 0;
        long totalSubKeys = 0, totalDescriptors = 0, totalBlocks = 0, totalBytes = 0;
        var validator = new ProfileValidator();

        for (var i = 0; i < SeedCount; i++)
        {
            var seed = StudySeed(i);
            var start = Stopwatch.GetTimestamp();
            var profile = CipherProfileGenerator.Generate((byte[])seed.Clone(), new HmacSha256ByteStream(seed), out var stats);
            var elapsed = Stopwatch.GetElapsedTime(start);

            Assert.True(validator.Validate(profile).IsValid);
            Assert.Equal(8, profile.Rounds.Length);
            Assert.Equal(40, profile.TransformationCount);
            Assert.Equal(8, profile.Rounds.SelectMany(r => r.Transformations).Count(t => t.Type == TransformationType.XorRoundKey));

            var encoded = Serializer.Serialize(profile);
            Assert.Equal(2505, encoded.Length);
            Assert.Equal(profile, Serializer.Deserialize(encoded));
            var fingerprint = Serializer.ComputeFingerprint(profile);
            Assert.Equal(fingerprint, Serializer.ComputeFingerprint(Serializer.Deserialize(encoded)));
            Assert.Equal(Serializer.Serialize(CipherProfileGenerator.Generate(seed)), encoded);

            using (var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys))
            {
                var original = Enumerable.Range(0, 16).Select(k => (byte)(k * 16 + (i % 16))).ToArray();
                var state = (byte[])original.Clone();
                pipeline.Forward(state);
                Assert.NotEqual(original, state);
                pipeline.Inverse(state);
                Assert.Equal(original, state);
                pipeline.Inverse(state);
                pipeline.Forward(state);
                Assert.Equal(original, state);
            }

            var manual = new CipherProfile(0, [], profile.Rounds.ToArray());
            var signature = new StringBuilder();
            for (var r = 0; r < 8; r++)
            {
                var types = string.Concat(profile.Rounds[r].Transformations.Select(t => (int)t.Type));
                signature.Append(types).Append(r < 7 ? '-' : string.Empty);
                orderCounts[r, orderIndex[types[2..]]]++;
                var items = profile.Rounds[r].Transformations;
                subs.Add(Hex(items[1].Parameters.ToArray()));
                perms.Add(Hex(items.First(t => t.Type == TransformationType.PermuteBytes).Parameters.ToArray()));
                rots.Add(Hex(items.First(t => t.Type == TransformationType.RotateWords32).Parameters.ToArray()));
                mats.Add(Hex(items.First(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray()));
            }

            rows.Add(new Row(i, Hex(seed), fingerprint, Serializer.ComputeFingerprint(manual), signature.ToString(), encoded.Length, elapsed.TotalMicroseconds, stats));
            totalSub += stats.SubstitutionRejections;
            totalPerm += stats.PermutationRejections;
            totalRot += stats.RotationRejections;
            totalMat += stats.MatrixRejections;
            totalBlocks += stats.BlocksProduced;
            totalBytes += stats.BytesConsumed;
            totalSubKeys += 8;
            totalDescriptors += profile.TransformationCount;
        }

        var distinctFingerprints = rows.Select(r => r.Fingerprint).Distinct().Count();
        var distinctDescriptorSequences = rows.Select(r => r.DescriptorFingerprint).Distinct().Count();
        var distinctSignatures = rows.Select(r => r.OrderSignature).Distinct().Count();

        // Seeds are unique by construction, so canonical encodings differ; the other counts are observations, not assertions of a goal.
        Assert.Equal(SeedCount, rows.Select(r => r.Seed).Distinct().Count());
        Assert.Equal(SeedCount, distinctFingerprints);

        // Observed in the recorded run: 1,000 descriptor sequences and 999 order signatures (one birthday collision among 1,679,616 possible).
        // The bounds are deliberately loose: they pin the order of magnitude, not a property the generator promises.
        Assert.Equal(SeedCount, distinctDescriptorSequences);
        Assert.InRange(distinctSignatures, 990, SeedCount);
        for (var r = 0; r < 8; r++)
        {
            Assert.Equal(SeedCount, Enumerable.Range(0, 6).Sum(c => orderCounts[r, c]));
        }
        Assert.Equal(SeedCount * 8L, totalSubKeys);
        Assert.Equal(SeedCount * 40L, totalDescriptors);

        var export = Environment.GetEnvironmentVariable("DCL_M03_EXPORT_DIR");
        if (string.IsNullOrEmpty(export))
        {
            return;
        }

        Directory.CreateDirectory(export);
        var micros = rows.Select(r => r.Microseconds).Order().ToArray();
        var summary = new
        {
            study = "DCL-M03-study-v1",
            seeds = SeedCount,
            generatorVersion = 1,
            serializedBytes = rows.Select(r => r.Bytes).Distinct().Order().ToArray(),
            distinctSeeds = rows.Select(r => r.Seed).Distinct().Count(),
            distinctCanonicalFingerprints = distinctFingerprints,
            distinctDescriptorSequencesExcludingSeed = distinctDescriptorSequences,
            distinctOrderSignatures = distinctSignatures,
            possibleOrderSignatures = 1_679_616,
            linearLayerOrderByRound = Enumerable.Range(0, 8).ToDictionary(
                r => $"round{r}",
                r => orderIndex.ToDictionary(kv => kv.Key, kv => orderCounts[r, kv.Value])),
            distinctParameterEncodings = new
            {
                substitution = new { total = SeedCount * 8, distinct = subs.Count },
                permutation = new { total = SeedCount * 8, distinct = perms.Count },
                rotation = new { total = SeedCount * 8, distinct = rots.Count },
                matrix = new { total = SeedCount * 8, distinct = mats.Count },
            },
            rejections = new { substitution = totalSub, permutation = totalPerm, rotation = totalRot, matrix = totalMat },
            streamBlocksTotal = totalBlocks,
            streamBytesConsumedTotal = totalBytes,
            meanBlocksPerProfile = (double)totalBlocks / SeedCount,
            latencyMicroseconds = new
            {
                min = micros[0],
                median = micros[micros.Length / 2],
                mean = micros.Average(),
                p95 = micros[(int)(micros.Length * 0.95)],
                max = micros[^1],
            },
            environment = new
            {
                runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                architecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
                processorCount = Environment.ProcessorCount,
                configuration = Environment.GetEnvironmentVariable("DCL_M03_CONFIGURATION") ?? "unspecified (run with -c Release)",
            },
            procedure = "One warm-up of 20 generations, then Stopwatch around each CipherProfileGenerator.Generate call on its own thread-local state; latency excludes serialization and pipeline checks.",
        };
        File.WriteAllText(Path.Combine(export, "m03_diversity_summary.json"), JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));

        var csv = new StringBuilder("index,seed,fingerprint,descriptor_fingerprint_v0,order_signature,bytes,latency_us,rej_substitution,rej_permutation,rej_rotation,rej_matrix,stream_blocks\n");
        foreach (var r in rows)
        {
            csv.Append(CultureInfo.InvariantCulture, $"{r.Index},{r.Seed},{r.Fingerprint},{r.DescriptorFingerprint},{r.OrderSignature},{r.Bytes},{r.Microseconds:F1},{r.Stats.SubstitutionRejections},{r.Stats.PermutationRejections},{r.Stats.RotationRejections},{r.Stats.MatrixRejections},{r.Stats.BlocksProduced}\n");
        }

        File.WriteAllText(Path.Combine(export, "m03_per_seed.csv"), csv.ToString());

        // Controls for later experiments (manual version 0 profiles; they carry no seed).
        var controls = new StringBuilder("index,control,fingerprint,bytes\n");
        var fixedParameters = CipherProfileGenerator.Generate(StudySeed(0));
        for (var i = 0; i < 10; i++)
        {
            var generated = CipherProfileGenerator.Generate(StudySeed(i));
            foreach (var (name, profile) in new[]
            {
                ("A_fixed_order_generated_parameters", ControlA(generated)),
                ("B_fixed_order_fixed_parameters", ControlB(fixedParameters)),
                ("C_generated_order_generated_parameters", new CipherProfile(0, [], generated.Rounds.ToArray())),
            })
            {
                Assert.True(new ProfileValidator().Validate(profile).IsValid);
                Assert.True(profile.IsManual);
                var encoded = Serializer.Serialize(profile);
                controls.Append(CultureInfo.InvariantCulture, $"{i},{name},{Serializer.ComputeFingerprint(profile)},{encoded.Length}\n");
            }
        }

        File.WriteAllText(Path.Combine(export, "m03_controls.csv"), controls.ToString());
    }

    /// <summary>Control A: every round keeps its generated parameters but uses the fixed order Permute, Rotate, Mix.</summary>
    internal static CipherProfile ControlA(CipherProfile generated) => new(0, [], generated.Rounds.Select(FixOrder).ToArray());

    /// <summary>Control B: the parameters of round 0 of the given profile repeated in all 8 rounds, in the fixed order.</summary>
    internal static CipherProfile ControlB(CipherProfile generated)
    {
        var round = FixOrder(generated.Rounds[0]);
        return new CipherProfile(0, [], Enumerable.Repeat(round, 8).ToArray());
    }

    private static RoundDefinition FixOrder(RoundDefinition round)
    {
        var items = round.Transformations;
        TransformationDescriptor Pick(TransformationType t) => items.First(d => d.Type == t);
        return new RoundDefinition(
            Pick(TransformationType.XorRoundKey),
            Pick(TransformationType.SubstituteBytes),
            Pick(TransformationType.PermuteBytes),
            Pick(TransformationType.RotateWords32),
            Pick(TransformationType.MixColumnsGf256));
    }

    [Fact]
    public void Control_profiles_are_manual_valid_and_run_through_the_pipeline()
    {
        var generated = CipherProfileGenerator.Generate(StudySeed(7));
        foreach (var control in new[] { ControlA(generated), ControlB(generated), new CipherProfile(0, [], generated.Rounds.ToArray()) })
        {
            Assert.True(control.IsManual);
            Assert.Empty(control.Seed);
            Assert.True(new ProfileValidator().Validate(control).IsValid);
            Assert.Equal(2473, Serializer.Serialize(control).Length);
            using var p = ExperimentalTransformationPipeline.Create(control, Subkeys);
            var s = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
            p.Forward(s);
            p.Inverse(s);
            Assert.Equal(Enumerable.Range(0, 16).Select(i => (byte)i), s);
        }

        Assert.NotEqual(Serializer.Serialize(ControlA(generated)), Serializer.Serialize(ControlB(generated)));
    }
}
