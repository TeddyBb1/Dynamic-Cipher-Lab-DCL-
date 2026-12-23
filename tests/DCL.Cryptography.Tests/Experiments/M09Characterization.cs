using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.KeyManagement;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// M09 characterization (M09_EXPERIMENTAL_PROTOCOL.md). Every input comes from SHA-256 streams; bit b of a block is
/// <c>(block[b / 8] &gt;&gt; (b % 8)) &amp; 1</c>. Writes raw integer statistics only; flags and tables are derived by tools/research/m09_analyze.py.
/// </summary>
internal static class M09Characterization
{
    public const int Bits = 128;

    /// <summary>The data sizes of one run (section 4 of the protocol, or the small set of section 7).</summary>
    public sealed record Sizes(int Avalanche, int BalanceBits, int IntegralSets, int Pairs, int Commutation)
    {
        public static readonly Sizes Main = new(256, 12, 16, 256, 64);
        public static readonly Sizes Small = new(16, 8, 2, 32, 8);
        public static readonly Sizes Followup = new(1024, 14, 64, 1024, 64);
    }

    /// <summary>One configuration: a cipher split into rounds. <see cref="Round"/> applies round r (0-based) in place.</summary>
    public interface IRounds : IDisposable
    {
        int Count { get; }

        void Round(int r, Span<byte> state);
    }

    public sealed class Stream(string label)
    {
        private readonly byte[] _prefix = Encoding.UTF8.GetBytes(label);
        private byte[] _block = [];
        private int _used;
        private uint _counter;

        public void Fill(Span<byte> output)
        {
            for (var i = 0; i < output.Length; i++)
            {
                if (_used == _block.Length)
                {
                    var input = new byte[_prefix.Length + 4];
                    _prefix.CopyTo(input, 0);
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(_prefix.Length), _counter++);
                    _block = SHA256.HashData(input);
                    _used = 0;
                }

                output[i] = _block[_used++];
            }
        }

        public byte[] Take(int n)
        {
            var b = new byte[n];
            Fill(b);
            return b;
        }
    }

    public static byte[] H(string s) => SHA256.HashData(Encoding.UTF8.GetBytes(s));

    public static byte[] Seed(string dataset, int i) => H($"DCL-M09/seed/{dataset}/{i}");

    /// <summary>The 8 round keys of key schedule v1 for <paramref name="masterKey"/> and the fixed salt.</summary>
    public static byte[] RoundKeys(ReadOnlySpan<byte> masterKey, int n)
    {
        var kt = new byte[DclKeySchedule.KeyLength];
        var rk = new byte[16 * n];
        DclKeySchedule.DeriveTransformKey(masterKey, H("DCL-M09/salt"), kt);
        DclKeySchedule.DeriveRoundKeys(kt, n, rk);
        return rk;
    }

    /// <summary>V4 profile or one of its weakened variants, as one single-round pipeline per round.</summary>
    public sealed class DclRounds : IRounds
    {
        private readonly ExperimentalTransformationPipeline[] _rounds;

        public DclRounds(IReadOnlyList<RoundDefinition> rounds, ReadOnlySpan<byte> roundKeys)
        {
            _rounds = new ExperimentalTransformationPipeline[rounds.Count];
            for (var r = 0; r < rounds.Count; r++)
            {
                var profile = new CipherProfile(ProfileLimits.ManualGeneratorVersion, [], rounds[r]);
                _rounds[r] = ExperimentalTransformationPipeline.Create(profile, roundKeys.Slice(16 * r, 16));
            }
        }

        public int Count => _rounds.Length;

        public void Round(int r, Span<byte> state) => _rounds[r].Forward(state);

        public void Dispose()
        {
            foreach (var p in _rounds)
            {
                p.Dispose();
            }
        }
    }

    /// <summary>Builds a configuration of the protocol's section 3. V4 rounds have exactly one XorRoundKey each (checked).</summary>
    public static DclRounds Build(string cls, CipherProfile profile, ReadOnlySpan<byte> masterKey)
    {
        var rounds = profile.Rounds.ToList();
        if (rounds.Any(r => r.Transformations.Count(t => t.Type == TransformationType.XorRoundKey) != 1))
        {
            throw new InvalidOperationException("Expected one XorRoundKey per round.");
        }

        var rk = RoundKeys(masterKey, rounds.Count);
        switch (cls)
        {
            case "v4":
                return new DclRounds(rounds, rk);
            case "affine":
                var affine = Enumerable.Range(0, 256).Select(x => (byte)(x ^ 0x63)).ToArray();
                return new DclRounds(rounds.Select(r => new RoundDefinition(r.Transformations.Select(t => t.Type == TransformationType.SubstituteBytes ? new TransformationDescriptor(t.Type, affine) : t).ToArray())).ToList(), rk);
            case "nomix":
                return new DclRounds(rounds.Select(r => new RoundDefinition(r.Transformations.Where(t => t.Type != TransformationType.MixColumnsGf256).ToArray())).ToList(), rk);
            case "slide":
                var repeated = new byte[rk.Length];
                for (var r = 0; r < rounds.Count; r++)
                {
                    rk.AsSpan(0, 16).CopyTo(repeated.AsSpan(16 * r));
                }

                return new DclRounds(Enumerable.Repeat(rounds[0], rounds.Count).ToList(), repeated);
            default:
                throw new ArgumentException(cls, nameof(cls));
        }
    }

    /// <summary>AES-128 from FIPS-197, split into rounds: round 0 is AddRoundKey(k0) and round 1; rounds 1 to 9 are full, round 10 has no MixColumns.</summary>
    public sealed class AesRounds : IRounds
    {
        private static readonly byte[] S = BuildSBox();
        private readonly byte[] _w = new byte[176];

        public AesRounds(ReadOnlySpan<byte> key)
        {
            key.CopyTo(_w);
            byte rcon = 1;
            Span<byte> t = stackalloc byte[4];
            for (var i = 16; i < 176; i += 4)
            {
                _w.AsSpan(i - 4, 4).CopyTo(t);
                if (i % 16 == 0)
                {
                    var t0 = t[0];
                    t[0] = (byte)(S[t[1]] ^ rcon);
                    t[1] = S[t[2]];
                    t[2] = S[t[3]];
                    t[3] = S[t0];
                    rcon = Xtime(rcon);
                }

                for (var j = 0; j < 4; j++)
                {
                    _w[i + j] = (byte)(_w[i - 16 + j] ^ t[j]);
                }
            }
        }

        public int Count => 10;

        public void Round(int r, Span<byte> s)
        {
            if (r == 0)
            {
                Xor(s, 0);
            }

            for (var i = 0; i < 16; i++)
            {
                s[i] = S[s[i]];
            }

            Span<byte> t = stackalloc byte[16];
            for (var c = 0; c < 4; c++)
            {
                for (var row = 0; row < 4; row++)
                {
                    t[row + (4 * c)] = s[row + (4 * ((c + row) % 4))];
                }
            }

            if (r < 9)
            {
                for (var c = 0; c < 4; c++)
                {
                    byte a0 = t[4 * c], a1 = t[(4 * c) + 1], a2 = t[(4 * c) + 2], a3 = t[(4 * c) + 3];
                    var all = (byte)(a0 ^ a1 ^ a2 ^ a3);
                    t[4 * c] ^= (byte)(all ^ Xtime((byte)(a0 ^ a1)));
                    t[(4 * c) + 1] ^= (byte)(all ^ Xtime((byte)(a1 ^ a2)));
                    t[(4 * c) + 2] ^= (byte)(all ^ Xtime((byte)(a2 ^ a3)));
                    t[(4 * c) + 3] ^= (byte)(all ^ Xtime((byte)(a3 ^ a0)));
                }
            }

            t.CopyTo(s);
            Xor(s, 16 * (r + 1));
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_w);

        private static byte Xtime(byte x) => (byte)((x << 1) ^ ((x & 0x80) != 0 ? 0x1B : 0));

        private static byte[] BuildSBox()
        {
            var s = new byte[256];
            for (var x = 0; x < 256; x++)
            {
                var inv = x == 0 ? 0 : Enumerable.Range(1, 255).First(y => Mul((byte)x, (byte)y) == 1);
                var b = inv;
                var r = b;
                for (var k = 1; k <= 4; k++)
                {
                    r ^= ((b << k) | (b >> (8 - k))) & 0xFF;
                }

                s[x] = (byte)(r ^ 0x63);
            }

            return s;
        }

        private static byte Mul(byte a, byte b)
        {
            byte p = 0;
            for (var i = 0; i < 8; i++)
            {
                if ((b & 1) != 0)
                {
                    p ^= a;
                }

                a = Xtime(a);
                b >>= 1;
            }

            return p;
        }

        private void Xor(Span<byte> s, int offset)
        {
            for (var i = 0; i < 16; i++)
            {
                s[i] ^= _w[offset + i];
            }
        }
    }

    /// <summary>Raw statistics of one instance and round (all integers).</summary>
    public sealed class Row
    {
        public long M1Sum, M1SumSq, M1WSumSq;
        public int M1Min = int.MaxValue, M1Max, M1MaxDev, M1Zero;
        public int M3MaxDev, M3Const, M4Zero, M5Hold;
        public int M6Hold = -1;
    }

    /// <summary>Applies all rounds to <paramref name="input"/> and stores the state after each one.</summary>
    private static void All(IRounds c, ReadOnlySpan<byte> input, Span<byte> outs)
    {
        Span<byte> s = stackalloc byte[16];
        input.CopyTo(s);
        for (var r = 0; r < c.Count; r++)
        {
            c.Round(r, s);
            s.CopyTo(outs.Slice(16 * r, 16));
        }
    }

    private static void Full(IRounds c, Span<byte> s)
    {
        for (var r = 0; r < c.Count; r++)
        {
            c.Round(r, s);
        }
    }

    /// <summary>Runs metrics M1 to M6 on one instance. The stream has already delivered the key.</summary>
    public static Row[] Measure(IRounds c, Stream stream, Sizes z, bool commutation)
    {
        var rounds = c.Count;
        var rows = Enumerable.Range(0, rounds).Select(_ => new Row()).ToArray();
        var cells = new int[rounds, Bits, Bits];
        var outs = new byte[16 * rounds];
        var flipped = new byte[16 * rounds];
        var x = new byte[16];
        for (var n = 0; n < z.Avalanche; n++)
        {
            stream.Fill(x);
            All(c, x, outs);
            for (var i = 0; i < Bits; i++)
            {
                x[i >> 3] ^= (byte)(1 << (i & 7));
                All(c, x, flipped);
                x[i >> 3] ^= (byte)(1 << (i & 7));
                for (var r = 0; r < rounds; r++)
                {
                    var lo = MemoryMarshal.Read<ulong>(outs.AsSpan(16 * r)) ^ MemoryMarshal.Read<ulong>(flipped.AsSpan(16 * r));
                    var hi = MemoryMarshal.Read<ulong>(outs.AsSpan((16 * r) + 8)) ^ MemoryMarshal.Read<ulong>(flipped.AsSpan((16 * r) + 8));
                    long w = BitOperations.PopCount(lo) + BitOperations.PopCount(hi);
                    rows[r].M1WSumSq += w * w;
                    for (; lo != 0; lo &= lo - 1)
                    {
                        cells[r, i, BitOperations.TrailingZeroCount(lo)]++;
                    }

                    for (; hi != 0; hi &= hi - 1)
                    {
                        cells[r, i, 64 + BitOperations.TrailingZeroCount(hi)]++;
                    }
                }
            }
        }

        for (var r = 0; r < rounds; r++)
        {
            var row = rows[r];
            for (var i = 0; i < Bits; i++)
            {
                for (var j = 0; j < Bits; j++)
                {
                    var v = cells[r, i, j];
                    row.M1Sum += v;
                    row.M1SumSq += (long)v * v;
                    row.M1Min = Math.Min(row.M1Min, v);
                    row.M1Max = Math.Max(row.M1Max, v);
                    row.M1MaxDev = Math.Max(row.M1MaxDev, Math.Abs((2 * v) - z.Avalanche));
                    row.M1Zero += v == 0 ? 1 : 0;
                }
            }
        }

        // M3: base XOR j for the low BalanceBits bits.
        var m = 1 << z.BalanceBits;
        var ones = new int[rounds, Bits];
        var b = stream.Take(16);
        for (var j = 0; j < m; j++)
        {
            b.CopyTo(x, 0);
            x[0] ^= (byte)j;
            x[1] ^= (byte)(j >> 8);
            All(c, x, outs);
            for (var r = 0; r < rounds; r++)
            {
                for (var bit = 0; bit < Bits; bit++)
                {
                    ones[r, bit] += (outs[(16 * r) + (bit >> 3)] >> (bit & 7)) & 1;
                }
            }
        }

        for (var r = 0; r < rounds; r++)
        {
            for (var bit = 0; bit < Bits; bit++)
            {
                rows[r].M3MaxDev = Math.Max(rows[r].M3MaxDev, Math.Abs((2 * ones[r, bit]) - m));
                rows[r].M3Const += ones[r, bit] == 0 || ones[r, bit] == m ? 1 : 0;
            }
        }

        // M4: sets of 256 inputs differing in byte s mod 16.
        var sum = new byte[16 * rounds];
        for (var set = 0; set < z.IntegralSets; set++)
        {
            var baseSet = stream.Take(16);
            Array.Clear(sum);
            for (var v = 0; v < 256; v++)
            {
                baseSet.CopyTo(x, 0);
                x[set % 16] = (byte)v;
                All(c, x, outs);
                for (var k = 0; k < sum.Length; k++)
                {
                    sum[k] ^= outs[k];
                }
            }

            for (var r = 0; r < rounds; r++)
            {
                for (var k = 0; k < 16; k++)
                {
                    rows[r].M4Zero += sum[(16 * r) + k] == 0 ? 1 : 0;
                }
            }
        }

        // M5: F(x) ^ F(y) ^ F(x ^ y) ^ F(0).
        var f0 = new byte[16 * rounds];
        All(c, new byte[16], f0);
        var fy = new byte[16 * rounds];
        var fxy = new byte[16 * rounds];
        var y = new byte[16];
        var xy = new byte[16];
        for (var p = 0; p < z.Pairs; p++)
        {
            stream.Fill(x);
            stream.Fill(y);
            for (var k = 0; k < 16; k++)
            {
                xy[k] = (byte)(x[k] ^ y[k]);
            }

            All(c, x, outs);
            All(c, y, fy);
            All(c, xy, fxy);
            for (var r = 0; r < rounds; r++)
            {
                var holds = true;
                for (var k = 16 * r; k < 16 * (r + 1); k++)
                {
                    holds &= (outs[k] ^ fy[k] ^ fxy[k] ^ f0[k]) == 0;
                }

                rows[r].M5Hold += holds ? 1 : 0;
            }
        }

        // M6: F(f(x)) == f(F(x)) with f = round 0, at the last round only.
        if (commutation)
        {
            var hold = 0;
            Span<byte> a = stackalloc byte[16];
            Span<byte> d = stackalloc byte[16];
            for (var p = 0; p < z.Commutation; p++)
            {
                stream.Fill(x);
                x.CopyTo(a);
                c.Round(0, a);
                Full(c, a);
                x.CopyTo(d);
                Full(c, d);
                c.Round(0, d);
                hold += a.SequenceEqual(d) ? 1 : 0;
            }

            rows[rounds - 1].M6Hold = hold;
        }

        return rows;
    }

    public sealed record Instance(string Cls, string Dataset, int Index, int Key);

    /// <summary>The instances of the protocol (section 3), the pilot subset, or the small cross-check set (section 7).</summary>
    public static List<Instance> Plan(string mode)
    {
        var list = new List<Instance>();
        void V4(string dataset, int count, int keys)
        {
            for (var i = 0; i < count; i++)
            {
                for (var k = 0; k < keys; k++)
                {
                    list.Add(new("v4", dataset, i, k));
                }
            }
        }

        void Controls(int count)
        {
            foreach (var cls in new[] { "affine", "nomix", "slide" })
            {
                for (var i = 0; i < count; i++)
                {
                    list.Add(new(cls, "control", i, 0));
                }
            }
        }

        void Aes(int count)
        {
            for (var i = 0; i < count; i++)
            {
                list.Add(new("aes", "aes", i, 0));
            }
        }

        switch (mode)
        {
            case "main":
                V4("study", 128, 2);
                V4("holdout", 32, 2);
                Aes(32);
                Controls(16);
                break;
            case "pilot":
                V4("study", 8, 1);
                Aes(4);
                Controls(2);
                break;
            case "small":
                V4("study", 2, 1);
                list.Add(new("v4", "holdout", 0, 1));
                Aes(1);
                Controls(1);
                break;
            default:
                throw new ArgumentException(mode, nameof(mode));
        }

        return list;
    }

    public static Row[] Run(Instance inst, Sizes z, string suffix = "")
    {
        var stream = new Stream($"DCL-M09/{inst.Cls}/{inst.Dataset}/{inst.Index}/{inst.Key}{suffix}");
        if (inst.Cls == "aes")
        {
            using var aes = new AesRounds(stream.Take(16));
            return Measure(aes, stream, z, commutation: false);
        }

        var profile = CipherProfileGeneratorV4.Generate(Seed(inst.Dataset, inst.Index));
        using var dcl = Build(inst.Cls, profile, stream.Take(32));
        return Measure(dcl, stream, z, commutation: true);
    }

    public const string Header = "class,dataset,index,key,round,n_av,m1_sum,m1_sumsq,m1_wsumsq,m1_min,m1_max,m1_maxdev,m1_zero,m3_m,m3_maxdev,m3_const,m4_sets,m4_zero,m5_pairs,m5_hold,m6_n,m6_hold";

    public static IEnumerable<string> Lines(Instance inst, Sizes z, Row[] rows) => rows.Select((w, r) => string.Join(',', new object[]
    {
        inst.Cls, inst.Dataset, inst.Index, inst.Key, r + 1, z.Avalanche, w.M1Sum, w.M1SumSq, w.M1WSumSq, w.M1Min, w.M1Max, w.M1MaxDev, w.M1Zero,
        1 << z.BalanceBits, w.M3MaxDev, w.M3Const, z.IntegralSets, w.M4Zero, z.Pairs, w.M5Hold, w.M6Hold < 0 ? 0 : z.Commutation, w.M6Hold,
    }.Select(o => Convert.ToString(o, CultureInfo.InvariantCulture))));

    /// <summary>Runs <paramref name="instances"/> in parallel and writes <c>&lt;name&gt;.csv</c> and <c>&lt;name&gt;.json</c> to <paramref name="dir"/>.</summary>
    public static void Write(string dir, string name, string mode, IReadOnlyList<Instance> instances, Sizes z, string suffix, int threads)
    {
        Directory.CreateDirectory(dir);
        var started = DateTimeOffset.UtcNow;
        var clock = Stopwatch.StartNew();
        var results = new ConcurrentDictionary<int, (string[] Lines, double Seconds)>();
        Parallel.For(0, instances.Count, new ParallelOptions { MaxDegreeOfParallelism = threads }, i =>
        {
            var t = Stopwatch.StartNew();
            var rows = Run(instances[i], z, suffix);
            results[i] = (Lines(instances[i], z, rows).ToArray(), t.Elapsed.TotalSeconds);
        });
        var wall = clock.Elapsed.TotalSeconds;
        File.WriteAllText(Path.Combine(dir, name + ".csv"), string.Join('\n', new[] { Header }.Concat(Enumerable.Range(0, instances.Count).SelectMany(i => results[i].Lines))) + "\n"); // LF on every system: byte-identical data
        var perClass = instances.Select((inst, i) => (inst.Cls, results[i].Seconds)).GroupBy(p => p.Cls).ToDictionary(g => g.Key, g => Math.Round(g.Sum(p => p.Seconds), 2));
        var meta = new Dictionary<string, object>
        {
            ["mode"] = mode,
            ["suffix"] = suffix,
            ["sizes"] = z,
            ["instances"] = instances.Count,
            ["threads"] = threads,
            ["started_utc"] = started.ToString("O", CultureInfo.InvariantCulture),
            ["wall_seconds"] = Math.Round(wall, 2),
            ["cpu_seconds_per_class"] = perClass,
            ["os"] = RuntimeInformation.OSDescription,
            ["framework"] = RuntimeInformation.FrameworkDescription,
            ["processors"] = Environment.ProcessorCount,
            ["cpu"] = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? CpuInfo(),
        };
        File.WriteAllText(Path.Combine(dir, name + ".json"), JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string CpuInfo()
    {
        try
        {
            return File.ReadLines("/proc/cpuinfo").FirstOrDefault(l => l.StartsWith("model name", StringComparison.Ordinal))?.Split(':')[1].Trim() ?? "unknown";
        }
        catch (IOException)
        {
            return "unknown";
        }
    }
}
