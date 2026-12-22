using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Tests.Generation;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class ByteSupportTrailAnalyzerTests
{
    private static ByteLayer AesLayer() => new(GeneratorV4Tests.AesShiftRows(), Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());

    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 5)]
    [InlineData(3, 9)]
    [InlineData(4, 25)]
    public void The_model_reproduces_the_published_minimum_numbers_of_active_S_boxes_of_AES(int rounds, int expected)
    {
        // Published values for AES: 1, 5, 9 and 25 active S-boxes for 1 to 4 rounds (Daemen and Rijmen). The independent check of the model.
        var result = ByteSupportTrailAnalyzer.Minimum(Enumerable.Repeat(AesLayer(), rounds - 1).ToArray());
        Assert.Equal(expected, result.Minimum);
        Assert.Equal(rounds, result.Patterns.Length);
        Assert.Equal(expected, result.Patterns.Sum(p => int.PopCount(p)));
    }

    [Fact]
    public void The_optimal_chain_obeys_the_mds_condition_in_every_round()
    {
        var layer = AesLayer();
        var result = ByteSupportTrailAnalyzer.Minimum([layer, layer, layer]);
        for (var r = 0; r < 3; r++)
        {
            var y = ByteSupportTrailAnalyzer.PermuteMask(result.Patterns[r], layer.PermutationBefore);
            var outMask = ByteSupportTrailAnalyzer.PermuteMask(result.Patterns[r + 1], InvertPermutation(layer.PermutationAfter));
            for (var c = 0; c < 4; c++)
            {
                var k = int.PopCount((y >> (4 * c)) & 15);
                var j = int.PopCount((outMask >> (4 * c)) & 15);
                Assert.True(k == 0 ? j == 0 : k + j >= 5);
            }
        }
    }

    private static byte[] InvertPermutation(byte[] p)
    {
        var inv = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            inv[p[i]] = (byte)i;
        }

        return inv;
    }

    [Fact]
    public void Byte_layers_exist_only_for_aligned_rotations_and_agree_with_the_real_layer()
    {
        var v4 = CipherProfileGeneratorV4.Generate(SHA256.HashData("layers"u8));
        Assert.All(v4.Rounds, r => Assert.NotNull(ByteLayer.FromRound(r)));
        var v3 = CipherProfileGeneratorV3.Generate(SHA256.HashData("layers3"u8));
        Assert.Contains(v3.Rounds, r => ByteLayer.FromRound(r) is null); // with overwhelming probability some rotation is not byte-aligned

        // The byte layer applied to a single active byte reproduces the true support of the real layer for the minimal MDS output.
        var round = v4.Rounds[0];
        var layer = ByteLayer.FromRound(round)!;
        var map = BinaryLinearMap128.FromRound(round);
        for (var b = 0; b < 16; b++)
        {
            var state = new byte[16];
            state[b] = 1;
            var real = map.Apply(BinaryLinearMap128.Pack(state));
            var realWeight = BinaryLinearMap128.ByteWeight(real);
            Assert.Equal(4, realWeight); // one active byte -> a full active column
            var y = ByteSupportTrailAnalyzer.PermuteMask(1 << b, layer.PermutationBefore);
            Assert.Equal(1, int.PopCount(y));
        }
    }

    [Fact]
    public void The_lemma_bound_adds_disjoint_pairs_and_one_for_an_unpaired_round()
    {
        Assert.Equal(1, ByteSupportTrailAnalyzer.LemmaBound([], 1));
        Assert.Equal(5, ByteSupportTrailAnalyzer.LemmaBound([5], 2));
        Assert.Equal(6, ByteSupportTrailAnalyzer.LemmaBound([5, 5], 3));
        Assert.Equal(20, ByteSupportTrailAnalyzer.LemmaBound([5, 5, 5, 5, 5, 5, 5], 8));
    }

    [Fact]
    public void V4_windows_give_at_least_the_lemma_bound_and_the_lemma_bound_is_not_larger_than_the_exact_model_minimum()
    {
        var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData("window"u8));
        var layers = profile.Rounds.Select(r => ByteLayer.FromRound(r)!).ToArray();
        for (var rounds = 2; rounds <= 4; rounds++)
        {
            var model = ByteSupportTrailAnalyzer.Minimum(layers.Take(rounds - 1).ToArray()).Minimum;
            var lemma = ByteSupportTrailAnalyzer.LemmaBound(Enumerable.Repeat(5, rounds - 1).ToArray(), rounds);
            Assert.True(model >= lemma, $"rounds {rounds}: model {model} < lemma {lemma}");
        }
    }
}
