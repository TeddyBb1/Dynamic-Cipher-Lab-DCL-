using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using Xunit;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class ByteSupportRealLayerTests
{
    static int Pop(int x) => int.PopCount(x);

    // naive: apply a byte permutation to a byte-boolean vector, out[i]=in[p[i]]
    static bool[] Perm(bool[] v, byte[] p) { var r = new bool[16]; for (int i = 0; i < 16; i++) r[i] = v[p[i]]; return r; }
    static int ToMask(bool[] v) { int m = 0; for (int i = 0; i < 16; i++) if (v[i]) m |= 1 << i; return m; }
    static bool[] FromMask(int m) { var r = new bool[16]; for (int i = 0; i < 16; i++) r[i] = ((m >> i) & 1) != 0; return r; }

    static bool ColOk(int y, int z) { for (int c = 0; c < 4; c++) { int a = Pop((y >> (4 * c)) & 15), b = Pop((z >> (4 * c)) & 15); if (a == 0 ? b != 0 : a + b < 5) return false; } return true; }

    [Fact]
    public void Real_layer_support_obeys_model_for_all_orders()
    {
        var rng = new Random(7);
        int checkedCount = 0;
        for (int s = 0; s < 40; s++)
        {
            var prof = CipherProfileGeneratorV4.Generate(SHA256.HashData(BitConverter.GetBytes(s)));
            foreach (var round in prof.Rounds)
            {
                var layer = ByteLayer.FromRound(round)!;
                var map = BinaryLinearMap128.FromRound(round);
                var inv = new byte[16]; for (int i = 0; i < 16; i++) inv[layer.PermutationAfter[i]] = (byte)i;
                for (int t = 0; t < 30; t++)
                {
                    var st = new byte[16];
                    int m = rng.Next(1, 1 << 16);
                    for (int i = 0; i < 16; i++) if (((m >> i) & 1) != 0) st[i] = (byte)rng.Next(1, 256);
                    var outv = map.Apply(BinaryLinearMap128.Pack(st));
                    int zr = 0;
                    for (int i = 0; i < 16; i++) { if (((outv >> (8 * i)) & 0xFF) != 0 || false) { } }
                    // unpack: Pack layout assumed byte i at bits 8i
                    for (int i = 0; i < 16; i++) if ((byte)(outv >> (8 * i)) != 0) zr |= 1 << i;
                    int y = ByteSupportTrailAnalyzer.PermuteMask(m, layer.PermutationBefore);
                    int zmix = ToMask(Perm(FromMask(zr), inv)); // undo "after": zr[i]=zmix[after[i]] -> zmix[after[i]]=zr[i]
                    // Perm(v,inv)[i]=v[inv[i]]; zmix[j]=zr[inv[j]] where after[inv[j]]=j  => zr[i]=zmix[after[i]] OK
                    Assert.True(ColOk(y, zmix), $"s={s} m={m:x} y={y:x} zmix={zmix:x}");
                    checkedCount++;
                }
            }
        }
        Assert.True(checkedCount > 1000);
    }

    static int[] NaiveMin(List<ByteLayer> layers)
    {
        var f = new int[1 << 16]; Array.Fill(f, int.MaxValue); for (int m = 1; m < 1 << 16; m++) f[m] = Pop(m);
        foreach (var L in layers)
        {
            var pb = new int[1 << 16]; var pa = new int[1 << 16];
            for (int q = 0; q < 1 << 16; q++) { pb[q] = ToMask(Perm(FromMask(q), L.PermutationBefore)); pa[q] = ToMask(Perm(FromMask(q), L.PermutationAfter)); }
            var nx = new int[1 << 16]; Array.Fill(nx, int.MaxValue);
            for (int m = 1; m < 1 << 16; m++)
            {
                if (f[m] == int.MaxValue) continue;
                int y = pb[m];
                for (int zm = 1; zm < 1 << 16; zm++)
                {
                    if (!ColOk(y, zm)) continue;
                    int z = pa[zm];
                    int c = f[m] + Pop(z);
                    if (c < nx[z]) nx[z] = c;
                }
            }
            f = nx;
        }
        return f;
    }

    [Fact]
    public void Dp_equals_naive_for_one_and_two_layers()
    {
        var prof = CipherProfileGeneratorV4.Generate(SHA256.HashData("naive"u8));
        var ls = prof.Rounds.Select(r => ByteLayer.FromRound(r)!).ToList();
        for (int w = 0; w < 2; w++)
        {
            var win = ls.Skip(w * 2).Take(w + 1).ToList();
            var f = NaiveMin(win);
            int naive = f.Min();
            var res = ByteSupportTrailAnalyzer.Minimum(win);
            Assert.Equal(naive, res.Minimum);
            // chain consistency
            int tot = res.Patterns.Sum(p => Pop(p));
            Assert.Equal(res.Minimum, tot);
            for (int r = 0; r < win.Count; r++)
            {
                int y = ToMask(Perm(FromMask(res.Patterns[r]), win[r].PermutationBefore));
                bool ok = false;
                for (int zm = 1; zm < 1 << 16 && !ok; zm++) if (ColOk(y, zm) && ToMask(Perm(FromMask(zm), win[r].PermutationAfter)) == res.Patterns[r + 1]) ok = true;
                Assert.True(ok);
            }
        }
    }
}
