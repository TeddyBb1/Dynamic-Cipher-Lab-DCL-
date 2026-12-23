using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Transformations;

namespace DclBench;

/// <summary>
/// M09 profiling pass of the DCL-128 block function (<c>DclBench --profile &lt;new.csv&gt;</c>). Measures each step, the pipeline, allocations, the whole engine
/// and two bench-local alternatives that only estimate an upper bound for M10 (they are not in the library and change nothing).
/// </summary>
internal static class Profiling
{
    private static readonly List<string> Lines = ["item,ns_per_block_median,ns_min,ns_max,note"];

    public static int Run(string csv)
    {
        if (File.Exists(csv))
        {
            Console.Error.WriteLine("the output exists");
            return 2;
        }

        Console.WriteLine($"{RuntimeInformation.OSDescription}; {RuntimeInformation.FrameworkDescription}; logical processors {Environment.ProcessorCount}");
        var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData("DCL-M09/profile-bench"u8));
        var subkeys = SHA256.HashData("k"u8).Concat(SHA256.HashData("l"u8)).Concat(SHA256.HashData("m"u8)).Concat(SHA256.HashData("n"u8)).ToArray()[..(16 * 8)];
        var round = profile.Rounds[0].Transformations;
        IReversibleTransformation Make(TransformationType t) => t switch
        {
            TransformationType.SubstituteBytes => new SubstituteBytesTransformation(round.First(d => d.Type == t).Parameters.AsSpan()),
            TransformationType.PermuteBytes => new PermuteBytesTransformation(round.First(d => d.Type == t).Parameters.AsSpan()),
            TransformationType.RotateWords32 => new RotateWords32Transformation(round.First(d => d.Type == t).Parameters.AsSpan()),
            TransformationType.MixColumnsGf256 => new MixColumnsGf256Transformation(round.First(d => d.Type == t).Parameters.AsSpan()),
            _ => new XorRoundKeyTransformation(subkeys.AsSpan(0, 16)),
        };

        var block = new byte[16];
        var steps = new Dictionary<string, double>();
        foreach (var t in new[] { TransformationType.XorRoundKey, TransformationType.SubstituteBytes, TransformationType.PermuteBytes, TransformationType.RotateWords32, TransformationType.MixColumnsGf256 })
        {
            var step = Make(t);
            var n = 0;
            steps[t + ".Forward"] = Time($"step {t} Forward", 200_000, () =>
            {
                block[n++ & 15] ^= 0x5A; // a changing, non-degenerate state: a fixed block can make MixColumns look 70 times cheaper
                step.Forward(block);
            }, "one call, round-0 parameters");
            Time($"step {t} Inverse", 200_000, () =>
            {
                block[n++ & 15] ^= 0x5A;
                step.Inverse(block);
            }, "one call, round-0 parameters");
        }

        // Every one of the 40 real steps, on a block that changes between calls (a fixed block can hide data-dependent cost).
        var perType = new Dictionary<TransformationType, List<double>>();
        var keyIndex = 0;
        var varying = RandomNumberGenerator.GetBytes(16);
        foreach (var r in profile.Rounds)
        {
            foreach (var d in r.Transformations)
            {
                IReversibleTransformation step = d.Type switch
                {
                    TransformationType.SubstituteBytes => new SubstituteBytesTransformation(d.Parameters.AsSpan()),
                    TransformationType.PermuteBytes => new PermuteBytesTransformation(d.Parameters.AsSpan()),
                    TransformationType.RotateWords32 => new RotateWords32Transformation(d.Parameters.AsSpan()),
                    TransformationType.MixColumnsGf256 => new MixColumnsGf256Transformation(d.Parameters.AsSpan()),
                    _ => new XorRoundKeyTransformation(subkeys.AsSpan(16 * keyIndex++, 16)),
                };
                for (var i = 0; i < 2_000; i++)
                {
                    varying[i & 15] ^= (byte)i;
                    step.Forward(varying); // warm-up
                }

                var sw = Stopwatch.StartNew();
                for (var i = 0; i < 20_000; i++)
                {
                    varying[i & 15] ^= (byte)i;
                    step.Forward(varying);
                }

                (perType.TryGetValue(d.Type, out var list) ? list : perType[d.Type] = []).Add(sw.Elapsed.TotalNanoseconds / 20_000);
            }
        }

        foreach (var (t, list) in perType)
        {
            Note($"real steps {t} Forward, changing block: mean ns over its {list.Count} instances (min {list.Min():F0}, max {list.Max():F0})", list.Average());
        }

        var stepSum = steps.Values.Sum();
        Note("sum of the 5 steps of one round (Forward)", stepSum);
        using var pipeline = ExperimentalTransformationPipeline.Create(profile, subkeys);
        var forward = Time("pipeline Forward, 8 rounds", 200_000, () => pipeline.Forward(block), "40 steps through the interface");
        var inverse = Time("pipeline Inverse, 8 rounds", 200_000, () => pipeline.Inverse(block), "40 steps through the interface");
        Note("pipeline Forward minus 8 x the step sum (dispatch and checks)", forward - (8 * stepSum));
        foreach (var (name, value) in steps)
        {
            Note($"share of {name} in 8 x step sum (percent)", 100 * value / stepSum);
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 100_000; i++)
        {
            pipeline.Forward(block);
        }

        Note("bytes allocated per pipeline Forward (100,000 calls)", (GC.GetAllocatedBytesForCurrentThread() - before) / 100_000.0);

        // Whole engine (container, mode 2, AES-GCM): ns per 16-byte block for 1 MiB.
        var key = SHA256.HashData("bench-key"u8);
        var data = new byte[1024 * 1024];
        var options = new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var container = DclContainer.Encrypt(key, data, options);
        var blocks = data.Length / 16.0;
        Time("container encrypt 1 MiB, mode 2 (per block)", 3, () => DclContainer.Encrypt(key, data, options), "includes profile generation, key schedule, AEAD", blocks);
        Time("container decrypt 1 MiB, mode 2 (per block)", 3, () => DclContainer.Decrypt(key, container), "includes profile generation, key schedule, AEAD", blocks);
        var standard = new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Time("container encrypt 1 MiB, mode 1 (per block)", 50, () => DclContainer.Encrypt(key, data, standard), "AEAD only", blocks);

        // Opportunity 1 (bench-local, not in the library): MixColumns through 16 precomputed tables of 256 bytes for the same matrix.
        var matrix = round.First(d => d.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
        var tables = new byte[16 * 256];
        for (var e = 0; e < 16; e++)
        {
            for (var x = 0; x < 256; x++)
            {
                tables[(256 * e) + x] = Mul(matrix[e], (byte)x);
            }
        }

        var reference = Make(TransformationType.MixColumnsGf256);
        var a = RandomNumberGenerator.GetBytes(16);
        var b = a.ToArray();
        reference.Forward(a);
        TableMix(tables, b);
        if (!a.AsSpan().SequenceEqual(b))
        {
            throw new InvalidOperationException("the table prototype differs from the library");
        }

        var m = 0;
        Time("prototype A: MixColumns with 16 multiplication tables", 200_000, () =>
        {
            block[m++ & 15] ^= 0x5A;
            TableMix(tables, block);
        }, "estimate only; same result as the library (checked); table index depends on data (cache timing)");
        var check = RandomNumberGenerator.GetBytes(16);
        var check2 = check.ToArray();
        reference.Forward(check);
        BranchFreeMix(matrix, check2);
        if (!check.AsSpan().SequenceEqual(check2))
        {
            throw new InvalidOperationException("the branch-free prototype differs from the library");
        }

        Time("prototype B: MixColumns with a branch-free multiply", 200_000, () =>
        {
            block[m++ & 15] ^= 0x5A;
            BranchFreeMix(matrix, block);
        }, "estimate only; same result as the library (checked); no data-dependent branch or index");

        // Opportunity 2: CBC decryption has independent blocks; the inverse of 65,536 blocks on several threads (pipeline is thread-safe on separate buffers).
        var many = new byte[65536 * 16];
        RandomNumberGenerator.Fill(many);
        Time("inverse of 65,536 independent blocks, 1 thread (per block)", 3, () =>
        {
            for (var i = 0; i < 65536; i++)
            {
                pipeline.Inverse(many.AsSpan(16 * i, 16));
            }
        }, "sequential", 65536);
        var threads = Math.Max(1, Environment.ProcessorCount / 2);
        Time($"inverse of 65,536 independent blocks, {threads} threads (per block)", 3, () => Parallel.For(0, threads, new ParallelOptions { MaxDegreeOfParallelism = threads }, t =>
        {
            for (var i = t; i < 65536; i += threads)
            {
                pipeline.Inverse(many.AsSpan(16 * i, 16));
            }
        }), "estimate for parallel CBC decryption", 65536);

        File.WriteAllLines(csv, Lines);
        return 0;
    }

    private static void TableMix(byte[] t, Span<byte> s)
    {
        for (var c = 0; c < 4; c++)
        {
            byte x0 = s[4 * c], x1 = s[(4 * c) + 1], x2 = s[(4 * c) + 2], x3 = s[(4 * c) + 3];
            for (var r = 0; r < 4; r++)
            {
                s[(4 * c) + r] = (byte)(t[(256 * 4 * r) + x0] ^ t[(256 * ((4 * r) + 1)) + x1] ^ t[(256 * ((4 * r) + 2)) + x2] ^ t[(256 * ((4 * r) + 3)) + x3]);
            }
        }
    }

    private static void BranchFreeMix(byte[] mtx, Span<byte> s)
    {
        for (var c = 0; c < 4; c++)
        {
            byte x0 = s[4 * c], x1 = s[(4 * c) + 1], x2 = s[(4 * c) + 2], x3 = s[(4 * c) + 3];
            for (var r = 0; r < 4; r++)
            {
                s[(4 * c) + r] = (byte)(MulBranchFree(mtx[4 * r], x0) ^ MulBranchFree(mtx[(4 * r) + 1], x1) ^ MulBranchFree(mtx[(4 * r) + 2], x2) ^ MulBranchFree(mtx[(4 * r) + 3], x3));
            }
        }
    }

    /// <summary>Eight fixed iterations with masks instead of branches.</summary>
    private static byte MulBranchFree(byte a, byte b)
    {
        int p = 0, x = a, y = b;
        for (var i = 0; i < 8; i++)
        {
            p ^= -(y & 1) & x;
            x = (x << 1) ^ (-((x >> 7) & 1) & 0x11B);
            y >>= 1;
        }

        return (byte)p;
    }

    private static byte Mul(byte a, byte b)
    {
        var p = 0;
        int x = a;
        for (int y = b; y != 0; y >>= 1)
        {
            if ((y & 1) != 0)
            {
                p ^= x;
            }

            x <<= 1;
            if ((x & 0x100) != 0)
            {
                x ^= 0x11B;
            }
        }

        return (byte)p;
    }

    /// <summary>Median of 7 timed loops of <paramref name="iterations"/> calls, in ns per call divided by <paramref name="perCall"/>.</summary>
    private static double Time(string item, int iterations, Action op, string note, double perCall = 1)
    {
        op();
        var samples = new double[7];
        for (var s = 0; s < samples.Length; s++)
        {
            var sw = Stopwatch.StartNew();
            for (var i = 0; i < iterations; i++)
            {
                op();
            }

            samples[s] = sw.Elapsed.TotalNanoseconds / iterations / perCall;
        }

        Array.Sort(samples);
        Lines.Add(string.Join(',', Q(item), F(samples[3]), F(samples[0]), F(samples[^1]), Q(note)));
        Console.WriteLine($"{item}: {F(samples[3])} ns ({F(samples[0])}-{F(samples[^1])})");
        return samples[3];
    }

    private static void Note(string item, double value)
    {
        Lines.Add(string.Join(',', Q(item), F(value), string.Empty, string.Empty, "derived"));
        Console.WriteLine($"{item}: {F(value)}");
    }

    private static string Q(string s) => "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    private static string F(double v) => v.ToString("F1", CultureInfo.InvariantCulture);
}
