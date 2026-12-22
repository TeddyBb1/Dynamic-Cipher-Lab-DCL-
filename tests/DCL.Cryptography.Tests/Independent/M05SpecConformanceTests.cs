using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Independent;

/// <summary>
/// Conformance of the M05 production code to the written specification (GENERATOR_V3_SPECIFICATION.md, DIFFUSION_ANALYSIS.md) using only reference code
/// written in this file: GF(2^8) with 0x11B, the V3 HMAC stream and generator, brute-force branch numbers and a byte-level round layer.
/// </summary>
public sealed class M05SpecConformanceTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());

    private sealed record Vector(string Name, byte[] Seed, string FirstBlock, string Sha256, string Order, string FirstMatrix, string FinalState);

    private static readonly Vector[] Vectors =
    [
        new("A", new byte[32], "859255c37aa966a2b4ede256c2590c3a5286af49e4776c4a0e8543f177f2b005",
            "181788eb3319b825bbd6824647b4b4e03d7e9b64ad0dbc5a77377b03f5e162cf", "51234-51324-51243-51432-51423-51432-51234-51234",
            "13890a409c308862b8790f3490c0bd9b", "35ce2ffd174834e5e2b98a08d13a6629"),
        new("B", Enumerable.Range(0, 32).Select(i => (byte)i).ToArray(), "ee2b81c96be176a2d9e0305b985c30f5d09fb659d8c8399d53a5140086bc5e5a",
            "f7b64d67ecd0eaa720812314e39484adace8378be49b2d8ab6f351b54ac4691c", "51342-51432-51342-51324-51324-51342-51324-51342",
            "5d93d5f93e94210a73cb1f4646102f73", "d4dc2d1a9e1f80e5af21550edc38d3a0"),
        new("C", Enumerable.Repeat((byte)0xFF, 32).ToArray(), "0a9a45c979340081a72d79c5f002a2e76c916f648d7853e63fdf00a7b7623319",
            "c4905292b1bcea65e937dfac2835ba105f06338bc5bbbbef35a84aad75f0eaea", "51423-51234-51342-51324-51243-51342-51324-51432",
            "bd4e84321639abe9aa69f2777bca30c1", "8af72e84b87f4b0fa551b7d9aaf3f267"),
    ];

    // Frozen V1 / V2 vectors (profile SHA-256 and final state) from GENERATOR_V1_SPECIFICATION.md and GENERATOR_V2_SPECIFICATION.md, section 6.
    private static readonly (string Sha, string Final)[] V1Vectors =
    [
        ("9953a1fb73babada2a65f7985002c5c8c488c440b8b996200a22ed2615fbdc11", "5c29abf5d054ac8b90aa92ba7911ab68"),
        ("07dd7322747acb1cfb6e3c2aa0a821479f30947ccac8aafcb978142f906ef1b1", "d89cab8064119c482f151bd64b018a99"),
        ("78625e1770d9f1958da8fe2108575cf225f126a2b3e59f1e6e2c575c8dac5453", "0088b1dae7dd144c7d76c605593e8e38"),
    ];

    private static readonly (string Sha, string Final)[] V2Vectors =
    [
        ("b1e93010bbecbfefd87ce8e512829361bdfef275388a44e52afce9f86584c819", "32f8d79a7f96fcf6ee0364a7b459f3a0"),
        ("b681a5edcf0a34cdc107d114e0c7970b71e297acd99a82ceacaff80518457ac2", "b5958159a199d922734a41723a63a511"),
        ("ada3845366bd8c68f9ff3ed4e0b809d2c8b05b73986d8a8f37314fe5b4b7a5ab", "246db6be27c9fdd8cc09cd08c61abef2"),
    ];

    // ---------------------------------------------------------------- reference: GF(2^8), 0x11B

    private static class Gf
    {
        internal static readonly byte[] MulTable = new byte[65536];
        internal static readonly byte[] InvTable = new byte[256];
        internal static readonly byte[] Sbox = new byte[256];

        static Gf()
        {
            for (var a = 0; a < 256; a++)
            {
                for (var b = 0; b < 256; b++)
                {
                    MulTable[(a << 8) | b] = SlowMul((byte)a, (byte)b);
                }
            }

            for (var a = 1; a < 256; a++)
            {
                for (var b = 1; b < 256; b++)
                {
                    if (MulTable[(a << 8) | b] == 1)
                    {
                        InvTable[a] = (byte)b;
                    }
                }
            }

            for (var a = 0; a < 256; a++)
            {
                int b = InvTable[a];
                var s = b ^ Rotl8(b, 1) ^ Rotl8(b, 2) ^ Rotl8(b, 3) ^ Rotl8(b, 4) ^ 0x63;
                Sbox[a] = (byte)s;
            }
        }

        internal static byte Mul(byte a, byte b) => MulTable[(a << 8) | b];

        private static int Rotl8(int v, int r) => ((v << r) | (v >> (8 - r))) & 0xFF;

        private static byte SlowMul(byte a, byte b)
        {
            int r = 0, x = a, y = b;
            while (y != 0)
            {
                if ((y & 1) != 0)
                {
                    r ^= x;
                }

                x <<= 1;
                if ((x & 0x100) != 0)
                {
                    x ^= 0x11B;
                }

                y >>= 1;
            }

            return (byte)r;
        }

        /// <summary>Rank by Gaussian elimination (own code, independent of the production routine).</summary>
        internal static int Rank(byte[] source, int rows, int cols)
        {
            var a = (byte[])source.Clone();
            var rank = 0;
            for (var col = 0; col < cols && rank < rows; col++)
            {
                var p = -1;
                for (var r = rank; r < rows; r++)
                {
                    if (a[(r * cols) + col] != 0)
                    {
                        p = r;
                        break;
                    }
                }

                if (p < 0)
                {
                    continue;
                }

                for (var c = 0; c < cols; c++)
                {
                    (a[(p * cols) + c], a[(rank * cols) + c]) = (a[(rank * cols) + c], a[(p * cols) + c]);
                }

                for (var r = rank + 1; r < rows; r++)
                {
                    var f = Mul(a[(r * cols) + col], InvTable[a[(rank * cols) + col]]);
                    if (f == 0)
                    {
                        continue;
                    }

                    for (var c = 0; c < cols; c++)
                    {
                        a[(r * cols) + c] ^= Mul(f, a[(rank * cols) + c]);
                    }
                }

                rank++;
            }

            return rank;
        }

        internal static byte[] Invert4(byte[] m)
        {
            var aug = new byte[4, 8];
            for (var r = 0; r < 4; r++)
            {
                for (var c = 0; c < 4; c++)
                {
                    aug[r, c] = m[(4 * r) + c];
                }

                aug[r, 4 + r] = 1;
            }

            for (var col = 0; col < 4; col++)
            {
                var p = col;
                while (aug[p, col] == 0)
                {
                    p++;
                }

                for (var c = 0; c < 8; c++)
                {
                    (aug[p, c], aug[col, c]) = (aug[col, c], aug[p, c]);
                }

                var s = InvTable[aug[col, col]];
                for (var c = 0; c < 8; c++)
                {
                    aug[col, c] = Mul(aug[col, c], s);
                }

                for (var r = 0; r < 4; r++)
                {
                    var f = aug[r, col];
                    if (r == col || f == 0)
                    {
                        continue;
                    }

                    for (var c = 0; c < 8; c++)
                    {
                        aug[r, c] ^= Mul(f, aug[col, c]);
                    }
                }
            }

            var inv = new byte[16];
            for (var r = 0; r < 4; r++)
            {
                for (var c = 0; c < 4; c++)
                {
                    inv[(4 * r) + c] = aug[r, 4 + c];
                }
            }

            return inv;
        }

        internal static byte[] MulVec(byte[] m, byte[] x)
        {
            var y = new byte[4];
            for (var r = 0; r < 4; r++)
            {
                for (var c = 0; c < 4; c++)
                {
                    y[r] ^= Mul(m[(4 * r) + c], x[c]);
                }
            }

            return y;
        }

        internal static byte[] Transpose(byte[] m)
        {
            var t = new byte[16];
            for (var r = 0; r < 4; r++)
            {
                for (var c = 0; c < 4; c++)
                {
                    t[(4 * c) + r] = m[(4 * r) + c];
                }
            }

            return t;
        }

        private static int Nz(uint v)
        {
            var t = v | (v >> 4);
            t |= t >> 2;
            t |= t >> 1;
            return BitOperations.PopCount(t & 0x01010101u);
        }

        internal static int Weight(byte[] v) => v.Count(b => b != 0);

        /// <summary>Brute force: min(5, min over x of weight &lt;= 2 of wt(x)+wt(Mx), same for M^-1). Exact because a minimal pair with total &lt;= 4 has a side of weight &lt;= 2.</summary>
        internal static int BranchBruteForce(byte[] m)
        {
            return Math.Min(5, Math.Min(MinTotal(m), MinTotal(Invert4(m))));
        }

        private static int MinTotal(byte[] m)
        {
            var col = new uint[4][];
            for (var c = 0; c < 4; c++)
            {
                col[c] = new uint[256];
                for (var a = 0; a < 256; a++)
                {
                    uint v = 0;
                    for (var r = 0; r < 4; r++)
                    {
                        v |= (uint)Mul(m[(4 * r) + c], (byte)a) << (8 * r);
                    }

                    col[c][a] = v;
                }
            }

            var best = int.MaxValue;
            for (var c = 0; c < 4; c++)
            {
                for (var a = 1; a < 256; a++)
                {
                    best = Math.Min(best, 1 + Nz(col[c][a]));
                }

                for (var d = c + 1; d < 4; d++)
                {
                    for (var a = 1; a < 256; a++)
                    {
                        var ca = col[c][a];
                        for (var b = 1; b < 256; b++)
                        {
                            var t = 2 + Nz(ca ^ col[d][b]);
                            if (t < best)
                            {
                                best = t;
                            }
                        }
                    }
                }
            }

            return best;
        }
    }

    // ---------------------------------------------------------------- reference: V3 generator

    private sealed class RefStream(byte[] seed)
    {
        private static readonly byte[] Label = Encoding.ASCII.GetBytes("DCL-128/v3/profile");
        private byte[] _block = [];
        private int _pos;
        private uint _counter;

        internal long Consumed { get; private set; }

        internal byte Next()
        {
            if (_pos == _block.Length)
            {
                var message = new byte[Label.Length + 5];
                Label.CopyTo(message, 0);
                message[Label.Length] = (byte)(_counter >> 24);
                message[Label.Length + 1] = (byte)(_counter >> 16);
                message[Label.Length + 2] = (byte)(_counter >> 8);
                message[Label.Length + 3] = (byte)_counter;
                message[Label.Length + 4] = 0x01;
                _block = HMACSHA256.HashData(seed, message);
                _pos = 0;
                _counter++;
            }

            Consumed++;
            return _block[_pos++];
        }

        internal int Sample(int n) => RefSample(Next, n);
    }

    private static int RefSample(Func<byte> next, int n)
    {
        var limit = (256 / n) * n;
        for (var i = 0; i < 1024; i++)
        {
            int x = next();
            if (x < limit)
            {
                return x % n;
            }
        }

        throw new InvalidOperationException("Reference sampler exhausted.");
    }

    private sealed class RefRound
    {
        internal byte[] Table = [];
        internal byte[] Perm = [];
        internal byte[] Rot = [];
        internal byte[] Matrix = [];
        internal int[] Order = [];
    }

    private static byte[] RefCauchy(Func<byte> next, out byte[] parameters)
    {
        var pool = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        for (var i = 0; i < 8; i++)
        {
            var j = i + RefSample(next, 256 - i);
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        parameters = pool[..8];
        var m = new byte[16];
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                m[(4 * i) + j] = Gf.InvTable[pool[i] ^ pool[4 + j]];
            }
        }

        return m;
    }

    private static byte[] RefBinaryMatrix(RefStream s)
    {
        for (var attempt = 0; attempt < 128; attempt++)
        {
            var rows = new byte[8];
            for (var i = 0; i < 8; i++)
            {
                rows[i] = s.Next();
            }

            if (BinaryRank(rows) == 8)
            {
                return rows;
            }
        }

        throw new InvalidOperationException("candidate cap");
    }

    private static int BinaryRank(byte[] rows)
    {
        var basis = new int[8];
        var rank = 0;
        foreach (var r in rows)
        {
            int v = r;
            for (var bit = 7; bit >= 0 && v != 0; bit--)
            {
                if (((v >> bit) & 1) == 0)
                {
                    continue;
                }

                if (basis[bit] == 0)
                {
                    basis[bit] = v;
                    rank++;
                    v = 0;
                }
                else
                {
                    v ^= basis[bit];
                }
            }
        }

        return rank;
    }

    private static int BinApply(byte[] rows, int x)
    {
        var y = 0;
        for (var i = 0; i < 8; i++)
        {
            y |= (BitOperations.PopCount((uint)(rows[i] & x)) & 1) << i;
        }

        return y;
    }

    private static RefRound[] RefGenerate(byte[] seed)
    {
        var s = new RefStream(seed);
        var rounds = new RefRound[8];
        for (var r = 0; r < 8; r++)
        {
            var round = new RefRound();
            var a = RefBinaryMatrix(s);
            var b = RefBinaryMatrix(s);
            var u = s.Next();
            var v = s.Next();
            round.Table = new byte[256];
            for (var x = 0; x < 256; x++)
            {
                round.Table[x] = (byte)(BinApply(b, Gf.Sbox[BinApply(a, x) ^ u]) ^ v);
            }

            for (var attempt = 0; ; attempt++)
            {
                Assert.True(attempt < 128, "reference permutation cap");
                var p = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
                for (var i = 15; i >= 1; i--)
                {
                    var j = s.Sample(i + 1);
                    (p[i], p[j]) = (p[j], p[i]);
                }

                if (!p.SequenceEqual(Enumerable.Range(0, 16).Select(i => (byte)i)))
                {
                    round.Perm = p;
                    break;
                }
            }

            for (var attempt = 0; ; attempt++)
            {
                Assert.True(attempt < 128, "reference rotation cap");
                var rot = new byte[4];
                for (var k = 0; k < 4; k++)
                {
                    rot[k] = (byte)s.Sample(32);
                }

                if (rot.Any(x => x != 0))
                {
                    round.Rot = rot;
                    break;
                }
            }

            round.Matrix = RefCauchy(s.Next, out _);
            round.Order = [2, 3, 4];
            for (var i = 2; i >= 1; i--)
            {
                var j = s.Sample(i + 1);
                (round.Order[i], round.Order[j]) = (round.Order[j], round.Order[i]);
            }

            rounds[r] = round;
        }

        return rounds;
    }

    private static byte[] RefSerialize(byte[] seed, RefRound[] rounds)
    {
        var o = new List<byte> { (byte)'D', (byte)'C', (byte)'L', (byte)'P', 1, 0, 3, 32 };
        o.AddRange(seed);
        o.Add(8);
        foreach (var r in rounds)
        {
            o.Add(5);
            Add(o, 5, []);
            Add(o, 1, r.Table);
            foreach (var t in r.Order)
            {
                Add(o, (byte)t, t == 2 ? r.Perm : t == 3 ? r.Rot : r.Matrix);
            }
        }

        return [.. o];

        static void Add(List<byte> list, byte type, byte[] parameters)
        {
            list.Add(type);
            list.Add((byte)(parameters.Length >> 8));
            list.Add((byte)parameters.Length);
            list.AddRange(parameters);
        }
    }

    private static void RefLinear(int type, byte[] parameters, byte[] state)
    {
        switch (type)
        {
            case 2:
                var copy = (byte[])state.Clone();
                for (var i = 0; i < 16; i++)
                {
                    state[i] = copy[parameters[i]];
                }

                break;
            case 3:
                for (var w = 0; w < 4; w++)
                {
                    var word = BitConverter.ToUInt32(state, 4 * w);
                    BitConverter.TryWriteBytes(state.AsSpan(4 * w, 4), BitOperations.RotateLeft(word, parameters[w]));
                }

                break;
            case 4:
                for (var c = 0; c < 4; c++)
                {
                    var col = Gf.MulVec(parameters, state[(4 * c)..((4 * c) + 4)]);
                    col.CopyTo(state, 4 * c);
                }

                break;
            default:
                throw new InvalidOperationException("not linear");
        }
    }

    private static byte[] RefEncrypt(RefRound[] rounds, byte[] input, byte[] subkeys)
    {
        var s = (byte[])input.Clone();
        for (var r = 0; r < rounds.Length; r++)
        {
            for (var i = 0; i < 16; i++)
            {
                s[i] = rounds[r].Table[s[i] ^ subkeys[(16 * r) + i]];
            }

            foreach (var t in rounds[r].Order)
            {
                RefLinear(t, t == 2 ? rounds[r].Perm : t == 3 ? rounds[r].Rot : rounds[r].Matrix, s);
            }
        }

        return s;
    }

    // ---------------------------------------------------------------- helpers

    private static byte[] Seed(int k) => SHA256.HashData(Encoding.ASCII.GetBytes($"m05-conformance-seed-{k}"));

    private static byte[] Range(int count) => Enumerable.Range(0, count).Select(i => (byte)i).ToArray();

    private static string OrderOf(CipherProfile p) =>
        string.Join('-', p.Rounds.Select(r => string.Concat(r.Transformations.Select(d => ((int)d.Type).ToString(System.Globalization.CultureInfo.InvariantCulture)))));

    private static byte[] MatrixOf(RoundDefinition r) =>
        r.Transformations.Single(d => d.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();

    private static byte[] FinalState(CipherProfile p)
    {
        using var pipeline = ExperimentalTransformationPipeline.Create(p, Range(128));
        var state = Range(16);
        pipeline.Forward(state);
        return state;
    }

    private sealed class ScriptedSource(byte[] data) : IByteSource
    {
        private int _pos;

        public int BlocksProduced => 0;

        public long BytesConsumed => _pos;

        public byte Next()
        {
            if (_pos >= data.Length)
            {
                throw new InvalidOperationException("script exhausted");
            }

            return data[_pos++];
        }
    }

    // ---------------------------------------------------------------- (1) frozen vectors and reference generator

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void FrozenVector_PublicApi_MatchesSpecification(int index)
    {
        var v = Vectors[index];
        var profile = CipherProfileGeneratorV3.Generate(v.Seed);
        var bytes = Serializer.Serialize(profile);

        Assert.Equal(3, profile.GeneratorVersion);
        Assert.Equal(2505, bytes.Length);
        Assert.Equal(v.Sha256, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        Assert.Equal(v.Sha256, Serializer.ComputeFingerprint(profile));
        Assert.Equal(v.Order, OrderOf(profile));
        Assert.Equal(v.FirstMatrix, Convert.ToHexStringLower(MatrixOf(profile.Rounds[0])));
        Assert.Equal(v.FinalState, Convert.ToHexStringLower(FinalState(profile)));
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(profile));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void FrozenVector_OwnReference_ReproducesSpecification(int index)
    {
        var v = Vectors[index];
        var first = new RefStream(v.Seed);
        var block = Enumerable.Range(0, 32).Select(_ => first.Next()).ToArray();
        Assert.Equal(v.FirstBlock, Convert.ToHexStringLower(block));

        var rounds = RefGenerate(v.Seed);
        var bytes = RefSerialize(v.Seed, rounds);
        Assert.Equal(v.Sha256, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        Assert.Equal(v.FirstMatrix, Convert.ToHexStringLower(rounds[0].Matrix));
        Assert.Equal(v.FinalState, Convert.ToHexStringLower(RefEncrypt(rounds, Range(16), Range(128))));
    }

    [Fact]
    public void ReferenceGenerator_ByteIdenticalToProduction_For25OtherSeeds()
    {
        for (var k = 0; k < 25; k++)
        {
            var seed = Seed(k);
            var expected = RefSerialize(seed, RefGenerate(seed));
            var actual = Serializer.Serialize(CipherProfileGeneratorV3.Generate(seed));
            Assert.True(expected.AsSpan().SequenceEqual(actual), $"profile bytes differ for seed {k}");
        }
    }

    [Fact]
    public void GeneratedProfiles_FollowRoundLayout_AndSeedIsCopied()
    {
        var seed = Seed(900);
        var profile = CipherProfileGeneratorV3.Generate(seed);
        seed[0] ^= 0xFF;
        Assert.Equal(Seed(900), profile.Seed.ToArray());
        Assert.Equal(8, profile.Rounds.Length);
        foreach (var round in profile.Rounds)
        {
            Assert.Equal(5, round.Transformations.Length);
            Assert.Equal(TransformationType.XorRoundKey, round.Transformations[0].Type);
            Assert.Empty(round.Transformations[0].Parameters);
            Assert.Equal(TransformationType.SubstituteBytes, round.Transformations[1].Type);
            Assert.Equal(256, round.Transformations[1].Parameters.Length);
            Assert.Equal([2, 3, 4], round.Transformations.Skip(2).Select(d => (int)d.Type).Order().ToArray());
        }

        Assert.Throws<ArgumentException>(() => { _ = CipherProfileGeneratorV3.Generate(new byte[31]); });
        Assert.Throws<ArgumentException>(() => { _ = CipherProfileGeneratorV3.Generate(new byte[33]); });
    }

    // ---------------------------------------------------------------- (2) Cauchy construction

    [Fact]
    public void Cauchy_AllZeroScript_SelectsZeroAndConsumesExactlyEightBytes()
    {
        var source = new ScriptedSource(new byte[64]);
        var parameters = new byte[8];
        CauchyMatrix.DrawParameters(source, parameters);

        Assert.Equal(Range(8), parameters);
        Assert.Contains((byte)0, parameters);
        Assert.Equal(8, source.BytesConsumed);

        var matrix = new byte[16];
        CauchyMatrix.Build(parameters, matrix);
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                Assert.Equal(Gf.InvTable[i ^ (4 + j)], matrix[(4 * i) + j]);
            }
        }
    }

    [Theory]
    [InlineData(new byte[] { 200, 255, 254, 0, 0, 0, 0, 0, 0 }, new byte[] { 200, 255, 2, 3, 4, 5, 6, 7 }, 9)]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 250, 249, 0 }, new byte[] { 0, 1, 2, 3, 4, 5, 255, 7 }, 9)]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 249, 255, 248 }, new byte[] { 0, 1, 2, 3, 4, 5, 6, 255 }, 10)]
    public void Cauchy_RejectedBytesAreConsumedAndSampleBoundIsExact(byte[] script, byte[] expected, int consumed)
    {
        var source = new ScriptedSource([.. script, .. new byte[16]]);
        var parameters = new byte[8];
        CauchyMatrix.DrawParameters(source, parameters);

        Assert.Equal(expected, parameters);
        Assert.Equal(consumed, source.BytesConsumed);
    }

    [Fact]
    public void Cauchy_RandomScripts_MatchOwnPartialFisherYatesAndConsumption()
    {
        var rng = new Random(20250101);
        for (var trial = 0; trial < 400; trial++)
        {
            var script = new byte[2048];
            rng.NextBytes(script);
            var source = new ScriptedSource(script);
            var parameters = new byte[8];
            CauchyMatrix.DrawParameters(source, parameters);

            var pos = 0;
            var m = RefCauchy(() => script[pos++], out var expected);
            Assert.Equal(expected, parameters);
            Assert.Equal(pos, source.BytesConsumed);
            Assert.Equal(8, parameters.Distinct().Count());

            var matrix = new byte[16];
            CauchyMatrix.Build(parameters, matrix);
            Assert.Equal(m, matrix);
        }
    }

    [Fact]
    public void Cauchy_SamplingExhaustion_AfterExactly1024DiscardedBytes()
    {
        // i = 0 accepts 0; i = 1 is Sample(255) where 255 is always discarded.
        var script = new byte[2000];
        Array.Fill(script, (byte)255);
        script[0] = 0;
        var source = new ScriptedSource(script);
        var ex = Assert.Throws<ProfileGenerationException>(() => CauchyMatrix.DrawParameters(source, new byte[8]));
        Assert.Equal(ProfileGenerationFailure.SamplingExhausted, ex.Failure);
        Assert.Equal(1 + 1024, source.BytesConsumed);
    }

    [Fact]
    public void Cauchy_Build_IsRowMajorAndSatisfiesProductIdentity()
    {
        byte[] p = [10, 20, 30, 40, 1, 2, 3, 4];
        var m = new byte[16];
        CauchyMatrix.Build(p, m);
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                var d = (byte)(p[i] ^ p[4 + j]);
                Assert.NotEqual(0, m[(4 * i) + j]);
                Assert.Equal(1, Gf.Mul(m[(4 * i) + j], d));
            }
        }

        Assert.NotEqual(m[1], m[4]); // a transposed layout would be detected
        Assert.Throws<ArgumentException>(() => CauchyMatrix.Build([1, 2, 3, 4, 5, 6, 7, 1], new byte[16]));
    }

    [Fact]
    public void Cauchy_ProfileMatrices_AreNeverIdentityOrZeroEntry()
    {
        for (var k = 0; k < 20; k++)
        {
            foreach (var round in CipherProfileGeneratorV3.Generate(Seed(2000 + k)).Rounds)
            {
                var m = MatrixOf(round);
                Assert.Equal(16, m.Length);
                Assert.DoesNotContain((byte)0, m);
                Assert.False(m.SequenceEqual(new byte[] { 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1 }));
            }
        }
    }

    // ---------------------------------------------------------------- (3) all 69 minors non-singular

    [Fact]
    public void GeneratedMatrices_All69SquareSubmatricesAreNonSingular_For504Matrices()
    {
        var matrices = 0;
        for (var k = 0; k < 63; k++)
        {
            foreach (var round in CipherProfileGeneratorV3.Generate(Seed(3000 + k)).Rounds)
            {
                var m = MatrixOf(round);
                var minors = 0;
                for (var rm = 1; rm < 16; rm++)
                {
                    for (var cm = 1; cm < 16; cm++)
                    {
                        var rows = Enumerable.Range(0, 4).Where(i => ((rm >> i) & 1) != 0).ToArray();
                        var cols = Enumerable.Range(0, 4).Where(i => ((cm >> i) & 1) != 0).ToArray();
                        if (rows.Length != cols.Length)
                        {
                            continue;
                        }

                        var sub = new byte[rows.Length * cols.Length];
                        for (var a = 0; a < rows.Length; a++)
                        {
                            for (var b = 0; b < cols.Length; b++)
                            {
                                sub[(a * cols.Length) + b] = m[(4 * rows[a]) + cols[b]];
                            }
                        }

                        Assert.Equal(rows.Length, Gf.Rank(sub, rows.Length, rows.Length));
                        minors++;
                    }
                }

                Assert.Equal(69, minors);
                Assert.True(DiffusionAnalyzer.IsMds(m));
                matrices++;
            }
        }

        Assert.Equal(504, matrices);
    }

    // ---------------------------------------------------------------- (4) branch numbers

    private static void AssertBranch(byte[] m, int expected)
    {
        var diff = DiffusionAnalyzer.DifferentialBranchNumber(m);
        var lin = DiffusionAnalyzer.LinearBranchNumber(m);
        Assert.Equal(expected, diff.Value);
        Assert.Equal(expected, lin.Value);
        Assert.Equal(expected, Gf.BranchBruteForce(m));
        Assert.Equal(expected, Gf.BranchBruteForce(Gf.Transpose(m)));
    }

    private static void AssertWitness(byte[] m, BranchNumberResult r)
    {
        Assert.NotEqual(0, Gf.Weight(r.InputWitness));
        var y = Gf.MulVec(m, r.InputWitness);
        Assert.Equal(y, r.OutputWitness);
        Assert.Equal(r.Value, Gf.Weight(r.InputWitness) + Gf.Weight(y));
    }

    [Fact]
    public void BranchNumbers_KnownMatrices()
    {
        AssertBranch([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1], 2);
        AssertBranch([2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 5, 0, 0, 0, 0, 7], 2);
        AssertBranch([2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2], 5);
        AssertBranch([0x0e, 0x0b, 0x0d, 0x09, 0x09, 0x0e, 0x0b, 0x0d, 0x0d, 0x09, 0x0e, 0x0b, 0x0b, 0x0d, 0x09, 0x0e], 5);

        var cauchy = new byte[16];
        CauchyMatrix.Build(Range(8), cauchy);
        AssertBranch(cauchy, 5);
        Assert.True(DiffusionAnalyzer.IsMds(cauchy));
        Assert.False(DiffusionAnalyzer.IsMds([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]));

        foreach (var m in new[] { cauchy, new byte[] { 2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2 } })
        {
            AssertWitness(m, DiffusionAnalyzer.DifferentialBranchNumber(m));
            AssertWitness(Gf.Transpose(m), DiffusionAnalyzer.LinearBranchNumber(m));
        }
    }

    [Fact]
    public void BranchNumbers_150RandomInvertibleMatrices_MatchBruteForce()
    {
        var rng = new Random(424242);
        var seen = new HashSet<int>();
        var count = 0;
        while (count < 150)
        {
            var density = (count % 3) switch { 0 => 1.0, 1 => 0.6, _ => 0.35 };
            var m = new byte[16];
            for (var i = 0; i < 16; i++)
            {
                m[i] = rng.NextDouble() < density ? (byte)rng.Next(1, 256) : (byte)0;
            }

            if (Gf.Rank(m, 4, 4) != 4)
            {
                continue;
            }

            count++;
            var bfDiff = Gf.BranchBruteForce(m);
            var bfLin = Gf.BranchBruteForce(Gf.Transpose(m));
            var diff = DiffusionAnalyzer.DifferentialBranchNumber(m);
            var lin = DiffusionAnalyzer.LinearBranchNumber(m);
            Assert.Equal(bfDiff, diff.Value);
            Assert.Equal(bfLin, lin.Value);
            AssertWitness(m, diff);
            AssertWitness(Gf.Transpose(m), lin);
            Assert.Equal(bfDiff == 5 && bfLin == 5, DiffusionAnalyzer.IsMds(m));
            Assert.Equal(bfDiff == 5, bfLin == 5);
            seen.Add(bfDiff);
        }

        Assert.True(seen.Count >= 3, "random sample should exercise several branch numbers");
    }

    [Fact]
    public void BranchNumbers_SingularAndMalformedInput_FollowSpecification()
    {
        var zero = new byte[16];
        byte[] rank3 = [1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        foreach (var singular in new[] { zero, rank3 })
        {
            Assert.Throws<ArgumentException>(() => { _ = DiffusionAnalyzer.DifferentialBranchNumber(singular); });
            Assert.Throws<ArgumentException>(() => { _ = DiffusionAnalyzer.LinearBranchNumber(singular); });
            Assert.False(DiffusionAnalyzer.IsMds(singular));
            Assert.Equal(Gf.Rank(singular, 4, 4), Gf256Matrix.Rank(singular, 4, 4));
        }

        Assert.Equal(0, Gf256Matrix.Rank(zero, 4, 4));
        Assert.Equal(3, Gf.Rank(rank3, 4, 4)); // rows 0 and 1 are equal, the other two are independent

        var shortMatrix = new byte[15];
        Assert.Throws<ArgumentException>(() => { _ = DiffusionAnalyzer.DifferentialBranchNumber(shortMatrix); });
        Assert.Throws<ArgumentException>(() => { _ = DiffusionAnalyzer.LinearBranchNumber(shortMatrix); });
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.IsMds(shortMatrix));
    }

    [Fact]
    public void Gf256Matrix_RankDeterminantMultiplyAgreeWithOwnReference()
    {
        var rng = new Random(99);
        for (var t = 0; t < 200; t++)
        {
            var m = new byte[16];
            rng.NextBytes(m);
            for (var i = 0; i < 16; i++)
            {
                if (rng.Next(3) == 0)
                {
                    m[i] = 0;
                }
            }

            Assert.Equal(Gf.Rank(m, 4, 4), Gf256Matrix.Rank(m, 4, 4));
            Assert.Equal(Gf.Rank(m, 4, 4) == 4, Gf256Matrix.Determinant(m, 4) != 0);
            var x = new byte[4];
            rng.NextBytes(x);
            Assert.Equal(Gf.MulVec(m, x), Gf256Matrix.Multiply(m, 4, 4, x));
            Assert.Equal(Gf.Transpose(m), Gf256Matrix.Transpose(m, 4, 4));
        }
    }

    // ---------------------------------------------------------------- (5) 128x128 layer

    private static byte[] ToBytes(UInt128 x) => Enumerable.Range(0, 16).Select(b => (byte)(x >> (8 * b))).ToArray();

    private static UInt128 FromBytes(byte[] s)
    {
        UInt128 v = 0;
        for (var b = 0; b < 16; b++)
        {
            v |= (UInt128)s[b] << (8 * b);
        }

        return v;
    }

    private static byte[] RefLayer(RoundDefinition round, byte[] state)
    {
        var s = (byte[])state.Clone();
        foreach (var d in round.Transformations)
        {
            if (d.Type is TransformationType.PermuteBytes or TransformationType.RotateWords32 or TransformationType.MixColumnsGf256)
            {
                RefLinear((int)d.Type, d.Parameters.ToArray(), s);
            }
        }

        return s;
    }

    private static byte[] RealLayer(RoundDefinition round, byte[] state)
    {
        var s = (byte[])state.Clone();
        foreach (var d in round.Transformations)
        {
            var parameters = d.Parameters.AsSpan();
            switch (d.Type)
            {
                case TransformationType.PermuteBytes:
                    new PermuteBytesTransformation(parameters).Forward(s);
                    break;
                case TransformationType.RotateWords32:
                    new RotateWords32Transformation(parameters).Forward(s);
                    break;
                case TransformationType.MixColumnsGf256:
                    new MixColumnsGf256Transformation(parameters).Forward(s);
                    break;
                default:
                    break;
            }
        }

        return s;
    }

    private static int Parity(UInt128 v) => (int)(UInt128.PopCount(v) & 1);

    private static int Nz64(ulong v)
    {
        var t = v | (v >> 4);
        t |= t >> 2;
        t |= t >> 1;
        return BitOperations.PopCount(t & 0x0101010101010101UL);
    }

    /// <summary>Brute force over all x of byte weight 1 or 2: the smallest wt(x)+wt(Lx), or int.MaxValue if it exceeds 3.</summary>
    private static int BruteMinTotalUpTo3(Func<byte[], byte[]> layer)
    {
        var lo = new ulong[16][];
        var hi = new ulong[16][];
        for (var i = 0; i < 16; i++)
        {
            lo[i] = new ulong[256];
            hi[i] = new ulong[256];
            for (var v = 1; v < 256; v++)
            {
                var s = new byte[16];
                s[i] = (byte)v;
                var y = layer(s);
                lo[i][v] = BitConverter.ToUInt64(y, 0);
                hi[i][v] = BitConverter.ToUInt64(y, 8);
            }
        }

        var best = int.MaxValue;
        for (var i = 0; i < 16; i++)
        {
            for (var a = 1; a < 256; a++)
            {
                best = Math.Min(best, 1 + Nz64(lo[i][a]) + Nz64(hi[i][a]));
            }

            for (var j = i + 1; j < 16; j++)
            {
                for (var a = 1; a < 256; a++)
                {
                    var la = lo[i][a];
                    var ha = hi[i][a];
                    for (var b = 1; b < 256; b++)
                    {
                        var t = 2 + Nz64(la ^ lo[j][b]) + Nz64(ha ^ hi[j][b]);
                        if (t < best)
                        {
                            best = t;
                        }
                    }
                }
            }
        }

        return best <= 3 ? best : int.MaxValue;
    }

    private static IEnumerable<RoundDefinition> LayerRounds()
    {
        for (var k = 0; k < 5; k++)
        {
            foreach (var round in CipherProfileGeneratorV3.Generate(Seed(5000 + k)).Rounds)
            {
                yield return round;
            }
        }
    }

    [Fact]
    public void Layer128_ApplyTransposeAndDependencyMatchReference_ForFiveProfiles()
    {
        var rng = new Random(5150);
        foreach (var round in LayerRounds())
        {
            var map = BinaryLinearMap128.FromRound(round);
            Assert.Equal(128, map.Rank);
            Assert.True(map.IsInvertible);

            var transposed = map.Transpose();
            var rows = map.Rows;
            var columns = map.Columns;
            for (var t = 0; t < 25; t++)
            {
                var xb = new byte[16];
                var mb = new byte[16];
                rng.NextBytes(xb);
                rng.NextBytes(mb);
                var x = FromBytes(xb);
                var m = FromBytes(mb);
                var image = map.Apply(x);

                Assert.Equal(RealLayer(round, xb), ToBytes(image));
                Assert.Equal(RefLayer(round, xb), ToBytes(image));
                Assert.Equal(Parity(m & image), Parity(transposed.Apply(m) & x));
            }

            var expectedDep = new ushort[16];
            for (var p = 0; p < 128; p++)
            {
                var e = new byte[16];
                e[p / 8] = (byte)(1 << (p % 8));
                var img = RefLayer(round, e);
                Assert.Equal(FromBytes(img), columns[p]);
                for (var o = 0; o < 128; o++)
                {
                    Assert.Equal(((columns[p] >> o) & 1) != 0, ((rows[o] >> p) & 1) != 0);
                    if (((columns[p] >> o) & 1) != 0)
                    {
                        expectedDep[o / 8] |= (ushort)(1 << (p / 8));
                    }
                }
            }

            Assert.Equal(expectedDep, map.ByteDependency());
        }
    }

    [Fact]
    public void Layer128_ExactBranchNumberCap4_AgreesWithBruteForceBoundForTotalWeightAtMost3()
    {
        var rounds = LayerRounds().ToArray();
        Assert.Equal(40, rounds.Length);
        var expected = new int[rounds.Length];
        Parallel.For(0, rounds.Length, k => expected[k] = BruteMinTotalUpTo3(s => RefLayer(rounds[k], s)));

        for (var k = 0; k < rounds.Length; k++)
        {
            var result = BinaryLinearMap128.FromRound(rounds[k]).ExactBranchNumber(4);
            if (expected[k] <= 3)
            {
                Assert.True(result.IsExact, $"layer {k}");
                Assert.Equal(expected[k], result.Value);
            }
            else if (result.IsExact)
            {
                Assert.Equal(4, result.Value);
            }
            else
            {
                Assert.Equal(5, result.Value);
                Assert.Equal(UInt128.Zero, result.InputWitness);
            }

            if (result.IsExact)
            {
                var xb = ToBytes(result.InputWitness);
                Assert.NotEqual(UInt128.Zero, result.InputWitness);
                Assert.Equal(result.Value, Gf.Weight(xb) + Gf.Weight(RefLayer(rounds[k], xb)));
            }
        }
    }

    [Fact]
    public void Layer128_ToyLayers_HaveKnownBranchNumbers()
    {
        var identity = BinaryLinearMap128.FromTransformations([]);
        var r = identity.ExactBranchNumber(4);
        Assert.True(r.IsExact);
        Assert.Equal(2, r.Value);

        var cauchy = new byte[16];
        CauchyMatrix.Build(Range(8), cauchy);
        var mix = BinaryLinearMap128.FromTransformations([new MixColumnsGf256Transformation(cauchy)]);
        var capped = mix.ExactBranchNumber(4);
        Assert.False(capped.IsExact);
        Assert.Equal(5, capped.Value);
        var exact = mix.ExactBranchNumber(5);
        Assert.True(exact.IsExact);
        Assert.Equal(5, exact.Value);
        var xb = ToBytes(exact.InputWitness);
        Assert.Equal(5, Gf.Weight(xb) + Gf.Weight(RefLayer(new RoundDefinition(new TransformationDescriptor(TransformationType.MixColumnsGf256, cauchy)), xb)));
    }

    // ---------------------------------------------------------------- (6) version separation

    [Fact]
    public void ProfileLimits_SupportedGeneratorVersions_AreZeroToFour()
    {
        Assert.Equal<ushort>([0, 1, 2, 3, 4], ProfileLimits.SupportedGeneratorVersions.ToArray());
        Assert.True(ProfileLimits.IsSupportedGeneratorVersion(4));
        Assert.False(ProfileLimits.IsSupportedGeneratorVersion(5));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void V1AndV2_FrozenVectorsUnchanged_AndV3IsSeparate(int index)
    {
        var seed = Vectors[index].Seed;
        var v1 = CipherProfileGenerator.Generate(seed);
        var v2 = CipherProfileGeneratorV2.Generate(seed);
        var v3 = CipherProfileGeneratorV3.Generate(seed);

        Assert.Equal(1, v1.GeneratorVersion);
        Assert.Equal(2, v2.GeneratorVersion);
        Assert.Equal(V1Vectors[index].Sha, Serializer.ComputeFingerprint(v1));
        Assert.Equal(V2Vectors[index].Sha, Serializer.ComputeFingerprint(v2));
        Assert.Equal(V1Vectors[index].Final, Convert.ToHexStringLower(FinalState(v1)));
        Assert.Equal(V2Vectors[index].Final, Convert.ToHexStringLower(FinalState(v2)));

        Assert.Equal(3, new HashSet<string>([Serializer.ComputeFingerprint(v1), Serializer.ComputeFingerprint(v2), Serializer.ComputeFingerprint(v3)]).Count);
        Assert.True(CipherProfileGenerator.MatchesGeneratedProfile(v1));
        Assert.True(CipherProfileGeneratorV2.MatchesGeneratedProfile(v2));
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(v3));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(v1));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(v2));
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(v3));
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(v3));
    }

    [Fact]
    public void V3_IsDeterministic_RoundTripsAndRejectsRelabelledOrTamperedProfiles()
    {
        for (var k = 0; k < 32; k++)
        {
            var seed = Enumerable.Repeat((byte)k, 32).ToArray();
            var a = CipherProfileGeneratorV3.Generate(seed);
            var b = CipherProfileGeneratorV3.Generate(seed);
            Assert.Equal(a, b);
            Assert.NotEqual(CipherProfileGeneratorV2.Generate(seed), a);
            Assert.NotEqual(CipherProfileGenerator.Generate(seed), a);
        }

        var profile = CipherProfileGeneratorV3.Generate(Seed(7000));
        var bytes = Serializer.Serialize(profile);
        Assert.Equal(profile, Serializer.Deserialize(bytes));
        Assert.Equal(3, (bytes[5] << 8) | bytes[6]);

        var future = (byte[])bytes.Clone();
        future[6] = 5;
        Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(future));

        var v2 = CipherProfileGeneratorV2.Generate(profile.Seed.AsSpan());
        var relabelled = new CipherProfile(3, v2.Seed.AsSpan(), v2.Rounds.AsSpan());
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(relabelled));

        var rounds = profile.Rounds.ToArray();
        var descriptors = rounds[0].Transformations.ToArray();
        var table = descriptors[1].Parameters.ToArray();
        (table[0], table[1]) = (table[1], table[0]);
        descriptors[1] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);
        rounds[0] = new RoundDefinition(descriptors);
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(new CipherProfile(3, profile.Seed.AsSpan(), rounds)));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(new CipherProfile(3, new byte[31], profile.Rounds.AsSpan())));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV3.MatchesGeneratedProfile(null!));
    }

    [Fact]
    public void GenerateFresh_ReturnsValidVersion3ProfileWithItsSeed()
    {
        var p = CipherProfileGeneratorV3.GenerateFresh();
        Assert.Equal(3, p.GeneratorVersion);
        Assert.Equal(32, p.Seed.Length);
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(p));
        Assert.True(Serializer.Serialize(p).AsSpan().SequenceEqual(RefSerialize(p.Seed.ToArray(), RefGenerate(p.Seed.ToArray()))));
    }
}
