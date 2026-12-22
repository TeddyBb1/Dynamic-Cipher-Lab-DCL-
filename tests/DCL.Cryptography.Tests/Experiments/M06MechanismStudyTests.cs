using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// M06 mechanism study (research, not part of the default suite): why do Cauchy (MDS) mixing matrices still give round layers with branch number 3 or 4?
/// Layers are built from controlled parameter classes (rotation class x permutation class x stage order) with a fixed pseudo-random generator, and the exact byte-weight
/// differential and linear branch numbers of the full 128-bit layer are computed with cap 5 (a result of 6 means "at least 6", never an exact value).
/// Enable with <c>DCL_RUN_M06_EXPERIMENTS=1</c>; output directory <c>DCL_M06_OUT</c>. The classes and the sample sizes were fixed before the run; nothing was tuned afterwards.
/// </summary>
public sealed class M06MechanismStudyTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("DCL_RUN_M06_EXPERIMENTS") == "1";

    private static readonly string[] Orders = ["PRM", "PMR", "RPM", "RMP", "MPR", "MRP"];
    private static readonly string[] RotationClasses = ["uniform32", "aligned", "nonaligned", "mixed"];
    private static readonly string[] PermutationClasses = ["uniform", "column_preserving", "column_spreading"];

    internal static byte[] RandomCauchy(Random rng)
    {
        var pool = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        for (var i = 0; i < 8; i++)
        {
            var j = i + rng.Next(256 - i);
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        var matrix = new byte[16];
        CauchyMatrix.Build(pool.AsSpan(0, 8), matrix);
        return matrix;
    }

    internal static byte[] RandomRotations(Random rng, string cls)
    {
        while (true)
        {
            var r = new byte[4];
            for (var i = 0; i < 4; i++)
            {
                r[i] = cls switch
                {
                    "uniform32" => (byte)rng.Next(32),
                    "aligned" => (byte)(8 * rng.Next(4)),
                    "nonaligned" => (byte)(rng.Next(32) is var v && v % 8 == 0 ? v + 1 + rng.Next(7) : v),
                    "mixed" => (byte)(i % 2 == 0 ? 8 * rng.Next(4) : rng.Next(32)),
                    _ => throw new ArgumentOutOfRangeException(nameof(cls)),
                };
            }

            if (r.Any(x => x != 0))
            {
                return r;
            }
        }
    }

    internal static byte[] RandomPermutation(Random rng, string cls)
    {
        while (true)
        {
            var p = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
            switch (cls)
            {
                case "uniform":
                    Shuffle(rng, p);
                    break;
                case "column_preserving": // whole columns move, bytes inside a column keep their relative order or are permuted inside the column
                    {
                        var cols = new[] { 0, 1, 2, 3 };
                        Shuffle(rng, cols);
                        for (var c = 0; c < 4; c++)
                        {
                            var inner = new[] { 0, 1, 2, 3 };
                            Shuffle(rng, inner);
                            for (var k = 0; k < 4; k++)
                            {
                                p[4 * c + k] = (byte)(4 * cols[c] + inner[k]);
                            }
                        }

                        break;
                    }

                case "column_spreading": // the four bytes of every input column land in four different columns (like ShiftRows)
                    {
                        var rows = new[] { 0, 1, 2, 3 };
                        for (var c = 0; c < 4; c++)
                        {
                            // output column c receives one byte from each input column, in a random arrangement of input rows
                            var cols = new[] { 0, 1, 2, 3 };
                            Shuffle(rng, cols);
                            Shuffle(rng, rows);
                            for (var k = 0; k < 4; k++)
                            {
                                p[4 * c + k] = (byte)(4 * cols[k] + rows[k]);
                            }
                        }

                        break;
                    }

                default:
                    throw new ArgumentOutOfRangeException(nameof(cls));
            }

            if (IsPermutation(p) && p.Select((v, i) => v == i).Any(x => !x))
            {
                return p;
            }
        }
    }

    private static bool IsPermutation(byte[] p) => p.Distinct().Count() == 16;

    private static void Shuffle<T>(Random rng, T[] a)
    {
        for (var i = a.Length - 1; i > 0; i--)
        {
            var j = rng.Next(i + 1);
            (a[i], a[j]) = (a[j], a[i]);
        }
    }

    internal static BinaryLinearMap128 Layer(string order, byte[] perm, byte[] rot, byte[] matrix)
    {
        var stages = new List<IReversibleTransformation>();
        foreach (var ch in order)
        {
            stages.Add(ch switch
            {
                'P' => new PermuteBytesTransformation(perm),
                'R' => new RotateWords32Transformation(rot),
                _ => new MixColumnsGf256Transformation(matrix),
            });
        }

        return BinaryLinearMap128.FromTransformations(stages);
    }

    [Fact]
    public void Mechanism_study_of_round_layer_branch_numbers()
    {
        Assert.SkipUnless(Enabled, "Set DCL_RUN_M06_EXPERIMENTS=1 to run the M06 experiments.");
        const int PerConfiguration = 150;
        var dir = Environment.GetEnvironmentVariable("DCL_M06_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m06");
        Directory.CreateDirectory(dir);

        var configurations = (from o in Orders from r in RotationClasses from p in PermutationClasses select (o, r, p)).ToArray();
        var results = new ConcurrentBag<(string o, string r, string p, int index, int bd, bool ed, int bl, bool el)>();
        Parallel.ForEach(configurations, cfg =>
        {
            var seedText = $"DCL-M06-mechanism|{cfg.o}|{cfg.r}|{cfg.p}";
            var seed = BitConverter.ToInt32(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(seedText)), 0);
            var rng = new Random(seed);
            for (var i = 0; i < PerConfiguration; i++)
            {
                var layer = Layer(cfg.o, RandomPermutation(rng, cfg.p), RandomRotations(rng, cfg.r), RandomCauchy(rng));
                var d = layer.ExactBranchNumber(5);
                var l = layer.Transpose().ExactBranchNumber(5);
                results.Add((cfg.o, cfg.r, cfg.p, i, d.Value, d.IsExact, l.Value, l.IsExact));
            }
        });

        var sb = new StringBuilder("order,rotation_class,permutation_class,index,b_diff,diff_exact,b_lin,lin_exact\n");
        foreach (var x in results.OrderBy(x => x.o, StringComparer.Ordinal).ThenBy(x => x.r, StringComparer.Ordinal).ThenBy(x => x.p, StringComparer.Ordinal).ThenBy(x => x.index))
        {
            sb.Append(CultureInfo.InvariantCulture, $"{x.o},{x.r},{x.p},{x.index},{x.bd},{(x.ed ? 1 : 0)},{x.bl},{(x.el ? 1 : 0)}\n");
        }

        File.WriteAllText(Path.Combine(dir, "m06_mechanism_layers.csv"), sb.ToString());
        Assert.Equal(configurations.Length * PerConfiguration, results.Count);
        // The proved case: aligned rotations make every layer a byte permutation around the block-diagonal MDS map, so both branch numbers are exactly 5.
        Assert.All(results.Where(x => x.r == "aligned"), x => Assert.True(x.bd == 5 && x.ed && x.bl == 5 && x.el));
    }

    private static byte[] Derive(string label, int i)
    {
        var data = new byte[label.Length + 4];
        Encoding.ASCII.GetBytes(label, data);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(label.Length), (uint)i);
        return System.Security.Cryptography.SHA256.HashData(data);
    }

    /// <summary>Real generated profiles of V1, V2 and V3 for the 1,000 M03 study seeds: the exact layer branch numbers of all 24,000 rounds and the structural features that explain them.</summary>
    [Fact]
    public void Real_profile_layers_with_structural_features()
    {
        Assert.SkipUnless(Enabled, "Set DCL_RUN_M06_EXPERIMENTS=1 to run the M06 experiments.");
        var dir = Environment.GetEnvironmentVariable("DCL_M06_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m06");
        Directory.CreateDirectory(dir);
        var rows = new ConcurrentBag<string>();
        Parallel.For(0, 1000, index =>
        {
            var seed = Derive("DCL-M03-study-v1", index);
            for (var version = 1; version <= 3; version++)
            {
                var profile = version switch
                {
                    1 => CipherProfileGenerator.Generate(seed),
                    2 => CipherProfileGeneratorV2.Generate(seed),
                    _ => CipherProfileGeneratorV3.Generate(seed),
                };
                for (var round = 0; round < profile.Rounds.Length; round++)
                {
                    var def = profile.Rounds[round];
                    var layer = BinaryLinearMap128.FromRound(def);
                    var d = layer.ExactBranchNumber(5);
                    var l = layer.Transpose().ExactBranchNumber(5);
                    var order = string.Concat(def.Transformations.Where(t => t.Type is TransformationType.PermuteBytes or TransformationType.RotateWords32 or TransformationType.MixColumnsGf256)
                        .Select(t => t.Type switch { TransformationType.PermuteBytes => 'P', TransformationType.RotateWords32 => 'R', _ => 'M' }));
                    var rot = def.Transformations.First(t => t.Type == TransformationType.RotateWords32).Parameters.ToArray();
                    var perm = def.Transformations.First(t => t.Type == TransformationType.PermuteBytes).Parameters.ToArray();
                    var nonAligned = rot.Count(x => x % 8 != 0);
                    var columnsHit = Enumerable.Range(0, 4).Min(c => Enumerable.Range(0, 4).Select(k => perm[4 * c + k] / 4).Distinct().Count());
                    rows.Add(string.Create(CultureInfo.InvariantCulture, $"{version},{index},{round},{order},{nonAligned},{columnsHit},{d.Value},{(d.IsExact ? 1 : 0)},{l.Value},{(l.IsExact ? 1 : 0)}"));
                }
            }
        });

        var sorted = rows.OrderBy(x => x, StringComparer.Ordinal).ToArray();
        File.WriteAllText(Path.Combine(dir, "m06_real_layers_v1_v2_v3.csv"), "version,index,round,order,nonaligned_rotations,min_columns_reached_by_an_input_column,b_diff,diff_exact,b_lin,lin_exact\n" + string.Join('\n', sorted) + "\n");
        Assert.Equal(24000, sorted.Length);
    }
}
