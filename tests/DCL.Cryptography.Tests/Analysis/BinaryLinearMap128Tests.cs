using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Tests.Transformations;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class BinaryLinearMap128Tests
{
    private static IReversibleTransformation Mix(byte[] m) => new MixColumnsGf256Transformation(m);

    private static IReversibleTransformation Permute(byte[] p) => new PermuteBytesTransformation(p);

    private static IReversibleTransformation Rotate(params byte[] r) => new RotateWords32Transformation(r);

    private static BinaryLinearMap128 Map(params IReversibleTransformation[] stages) => BinaryLinearMap128.FromTransformations(stages);

    private static int Parity(UInt128 v) => (int)(UInt128.PopCount(v) & 1);

    private static List<IReversibleTransformation> Stages(RoundDefinition round) =>
    [
        .. round.Transformations.Where(d => d.Type is TransformationType.PermuteBytes or TransformationType.RotateWords32 or TransformationType.MixColumnsGf256).Select(d => d.Type switch
        {
            TransformationType.PermuteBytes => Permute(d.Parameters.ToArray()),
            TransformationType.RotateWords32 => Rotate(d.Parameters.ToArray()),
            _ => Mix(d.Parameters.ToArray()),
        }),
    ];

    [Fact]
    public void The_empty_layer_is_the_identity_with_diagonal_byte_dependencies_and_branch_number_two()
    {
        var map = Map();
        for (var p = 0; p < 128; p++)
        {
            Assert.Equal(UInt128.One << p, map.Columns[p]);
        }

        Assert.True(map.IsInvertible);
        Assert.Equal(128, map.BitDependencyCount);
        Assert.Equal(Enumerable.Range(0, 16).Select(i => (ushort)(1 << i)).ToArray(), map.ByteDependency());
        var result = map.ExactBranchNumber(4);
        Assert.True(result.IsExact);
        Assert.Equal(2, result.Value);
    }

    [Fact]
    public void Permutation_convention_is_out_i_equals_in_perm_i()
    {
        byte[] perm = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
        var map = Map(Permute(perm));
        for (var b = 0; b < 16; b++)
        {
            var outputByte = Array.IndexOf(perm, (byte)b); // out[i] = in[perm[i]]: input byte b lands where perm[i] == b
            Assert.Equal((UInt128)1 << ((8 * outputByte) + 5), map.Columns[(8 * b) + 5]);
        }
    }

    [Fact]
    public void Rotation_is_little_endian_left_rotation_inside_each_32_bit_word_and_crosses_byte_boundaries()
    {
        var map = Map(Rotate(3, 8, 31, 1));
        // Word 0 rotates left by 3: word bit 6 (byte 0 bit 6) goes to bit 9 (byte 1 bit 1).
        Assert.Equal((UInt128)1 << 9, map.Columns[6]);
        // Word 1 rotates left by 8: byte 4 bit 0 (state bit 32) goes to word bit 8 = state bit 40.
        Assert.Equal((UInt128)1 << 40, map.Columns[32]);
        // Word 2 rotates left by 31: word bit 0 (state bit 64) goes to word bit 31 = state bit 95.
        Assert.Equal((UInt128)1 << 95, map.Columns[64]);
        // Word 3 rotates left by 1: word bit 31 (state bit 127) wraps to word bit 0 = state bit 96.
        Assert.Equal((UInt128)1 << 96, map.Columns[127]);
        // A single byte can spread to two bytes (this is why the 4x4 branch number is not the layer's branch number).
        Assert.Equal(2, BinaryLinearMap128.ByteWeight(map.Apply(0xFFUL)));
    }

    [Fact]
    public void Mix_columns_basis_images_follow_row_major_matrix_columns()
    {
        var map = Map(Mix(M05Reference.AesMixColumns));
        // Input byte 1 (value 1) in column 0 produces M[r,1] in output byte r of column 0.
        var image = map.Apply((UInt128)1 << 8);
        for (var r = 0; r < 4; r++)
        {
            Assert.Equal(M05Reference.AesMixColumns[(4 * r) + 1], (byte)((image >> (8 * r)) & 0xFF));
        }

        // Column 2 is independent of column 0.
        Assert.Equal(UInt128.Zero, map.Apply((UInt128)1 << 8) >> 32);
    }

    [Fact]
    public void The_matrix_reproduces_the_real_transformations_on_random_states_for_generated_rounds()
    {
        var random = new Random(3);
        for (var s = 0; s < 6; s++)
        {
            var profile = CipherProfileGeneratorV3.Generate(System.Security.Cryptography.SHA256.HashData([(byte)s]));
            foreach (var round in profile.Rounds)
            {
                var stages = Stages(round);
                var map = BinaryLinearMap128.FromRound(round);
                Assert.True(map.IsInvertible);
                for (var t = 0; t < 20; t++)
                {
                    var state = new byte[16];
                    random.NextBytes(state);
                    var expected = (byte[])state.Clone();
                    foreach (var st in stages)
                    {
                        st.Forward(expected);
                    }

                    Assert.Equal(BinaryLinearMap128.Pack(expected), map.Apply(BinaryLinearMap128.Pack(state)));
                }
            }
        }
    }

    [Fact]
    public void The_actual_stage_order_matters_and_is_respected()
    {
        var mix = Mix(M05Reference.AesMixColumns);
        var rot = Rotate(1, 2, 3, 4);
        var perm = Permute([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]);
        var forward = Map(perm, rot, mix);
        var reversed = Map(mix, rot, perm);
        Assert.NotEqual(forward.Columns, reversed.Columns);
        var state = Enumerable.Range(1, 16).Select(i => (byte)(i * 11)).ToArray();
        var expected = (byte[])state.Clone();
        perm.Forward(expected);
        rot.Forward(expected);
        mix.Forward(expected);
        Assert.Equal(BinaryLinearMap128.Pack(expected), forward.Apply(BinaryLinearMap128.Pack(state)));
    }

    [Fact]
    public void Transpose_satisfies_the_mask_identity_parity_m_and_Lx_equals_parity_LT_m_and_x()
    {
        var round = CipherProfileGeneratorV3.Generate(new byte[32]).Rounds[2];
        var map = BinaryLinearMap128.FromRound(round);
        var transposed = map.Transpose();
        var random = new Random(8);
        var bytes = new byte[32];
        for (var t = 0; t < 300; t++)
        {
            random.NextBytes(bytes);
            var x = BinaryLinearMap128.Pack(bytes.AsSpan(0, 16));
            var m = BinaryLinearMap128.Pack(bytes.AsSpan(16, 16));
            Assert.Equal(Parity(m & map.Apply(x)), Parity(transposed.Apply(m) & x));
        }

        Assert.Equal(map.Columns, transposed.Transpose().Columns);
        Assert.Equal(map.Rows, transposed.Columns);
    }

    [Fact]
    public void Dual_basis_identity_relates_binary_transpose_to_the_field_transpose_of_the_mixing_matrix()
    {
        // For one column: with D the dual-basis map (parity(D(a) AND x) = Tr(a x)), L_M^T D4 = D4 L_{M^T}. We check it on random field masks.
        var random = new Random(15);
        for (var seed = 1; seed <= 12; seed++)
        {
            var m = Oracles.RandomInvertibleMatrix(seed);
            var map = Map(Mix(m));
            var transposed = map.Transpose();
            for (var t = 0; t < 40; t++)
            {
                var a = new byte[4];
                random.NextBytes(a);
                var binaryMask = new byte[16];
                for (var r = 0; r < 4; r++)
                {
                    binaryMask[r] = M05Reference.Dual(a[r]);
                }

                var left = transposed.Apply(BinaryLinearMap128.Pack(binaryMask)); // L_M^T applied to D(a)
                var fieldImage = M05Reference.MatVec(M05Reference.Transpose(m), a); // M^T a in field coordinates
                var right = new byte[16];
                for (var r = 0; r < 4; r++)
                {
                    right[r] = M05Reference.Dual(fieldImage[r]);
                }

                Assert.Equal(BinaryLinearMap128.Pack(right), left);
            }
        }
    }

    [Fact]
    public void The_dual_basis_map_realises_the_trace_pairing()
    {
        for (var a = 0; a < 256; a += 7)
        {
            for (var x = 0; x < 256; x += 5)
            {
                Assert.Equal(M05Reference.Trace(M05Reference.Mul((byte)a, (byte)x)), (int)(UInt128.PopCount((UInt128)(M05Reference.Dual((byte)a) & x)) & 1));
            }
        }

        Assert.Equal(128, Enumerable.Range(0, 256).Count(z => M05Reference.Trace((byte)z) == 1)); // the trace is balanced
    }

    [Fact]
    public void Mixing_only_layers_have_the_branch_number_of_the_four_by_four_matrix_in_both_directions()
    {
        var matrices = new List<byte[]> { M05Reference.AesMixColumns, M05Reference.Cauchy([0, 1, 2, 3], [4, 5, 6, 7]) };
        matrices.AddRange(Enumerable.Range(1, 6).Select(Oracles.RandomInvertibleMatrix));
        foreach (var m in matrices)
        {
            var map = Map(Mix(m));
            var diff = map.ExactBranchNumber(5);
            var lin = map.Transpose().ExactBranchNumber(5);
            Assert.True(diff.IsExact && lin.IsExact); // a 4x4 matrix has branch number at most 5, so the cap-5 search is always exact
            Assert.Equal(DiffusionAnalyzer.DifferentialBranchNumber(m).Value, diff.Value);
            Assert.Equal(DiffusionAnalyzer.LinearBranchNumber(m).Value, lin.Value);
        }
    }

    [Fact]
    public void Single_byte_minima_and_histograms_for_an_MDS_mixing_layer()
    {
        var map = Map(Mix(M05Reference.AesMixColumns));
        Assert.Equal(Enumerable.Repeat(4, 16), map.SingleByteMinimumWeights());
        Assert.All(map.SingleByteWeightHistogram(), h => Assert.Equal(255, h.Sum()));
        Assert.All(map.SingleByteWeightHistogram(), h => Assert.Equal(255, h[4]));
        var dep = map.ByteDependency();
        Assert.Equal(Enumerable.Range(0, 16).Select(i => (ushort)(0xF << (4 * (i / 4)))).ToArray(), dep);
    }

    [Fact]
    public void Single_byte_minima_and_histograms_agree_with_direct_application_on_real_rounds_with_varying_weights()
    {
        // A round whose single-byte outputs have different weights (a fixed all-4 layer cannot tell a minimum from a maximum).
        var distinctMinMax = false;
        for (var s = 0; s < 4; s++)
        {
            var profile = CipherProfileGenerator.Generate(System.Security.Cryptography.SHA256.HashData([9, (byte)s, 0x66]));
            foreach (var round in profile.Rounds)
            {
                var map = BinaryLinearMap128.FromRound(round);
                var minima = map.SingleByteMinimumWeights();
                var histogram = map.SingleByteWeightHistogram();
                for (var b = 0; b < 16; b++)
                {
                    var counts = new int[17];
                    for (var val = 1; val < 256; val++)
                    {
                        var state = new byte[16];
                        state[b] = (byte)val;
                        counts[BinaryLinearMap128.ByteWeight(map.Apply(BinaryLinearMap128.Pack(state)))]++;
                    }

                    Assert.Equal(counts[..histogram[b].Length], histogram[b]);
                    Assert.Equal(Array.FindIndex(counts, c => c > 0), minima[b]);
                    distinctMinMax |= Array.FindLastIndex(counts, c => c > 0) != minima[b];
                }
            }
        }

        Assert.True(distinctMinMax, "the sample must contain a state byte whose output weights differ");
    }

    [Fact]
    public void Exact_branch_number_agrees_with_brute_force_for_total_weight_at_most_three_on_real_rounds()
    {
        for (var v = 1; v <= 3; v++)
        {
            for (var s = 0; s < 4; s++)
            {
                var seed = System.Security.Cryptography.SHA256.HashData([(byte)v, (byte)s, 0x55]);
                var profile = v switch
                {
                    1 => CipherProfileGenerator.Generate(seed),
                    2 => CipherProfileGeneratorV2.Generate(seed),
                    _ => CipherProfileGeneratorV3.Generate(seed),
                };
                foreach (var round in profile.Rounds)
                {
                    var stages = Stages(round);
                    var map = BinaryLinearMap128.FromRound(round);
                    var exact = map.ExactBranchNumber(3);

                    // B <= 3 iff some pair (wt x, wt Lx) is (1,1), (1,2) or (2,1): scan single-byte inputs of L and single-byte inputs of L^-1.
                    var minForward = int.MaxValue;
                    var minBackward = int.MaxValue;
                    for (var b = 0; b < 16; b++)
                    {
                        for (var val = 1; val < 256; val++)
                        {
                            var x = new byte[16];
                            x[b] = (byte)val;
                            var f = (byte[])x.Clone();
                            foreach (var st in stages)
                            {
                                st.Forward(f);
                            }

                            minForward = Math.Min(minForward, f.Count(c => c != 0));
                            var g = (byte[])x.Clone();
                            for (var k = stages.Count - 1; k >= 0; k--)
                            {
                                stages[k].Inverse(g);
                            }

                            minBackward = Math.Min(minBackward, g.Count(c => c != 0));
                        }
                    }

                    var best = Math.Min(minForward, minBackward) + 1;
                    if (best <= 3)
                    {
                        Assert.True(exact.IsExact);
                        Assert.Equal(best, exact.Value);
                    }
                    else
                    {
                        Assert.False(exact.IsExact);
                        Assert.Equal(4, exact.Value);
                    }
                }
            }
        }
    }

    [Fact]
    public void Exact_results_carry_a_verified_witness_and_a_low_cap_gives_only_a_lower_bound()
    {
        var map = Map(Mix(M05Reference.AesMixColumns));
        var below = map.ExactBranchNumber(4);
        Assert.False(below.IsExact);
        Assert.Equal(5, below.Value); // proven lower bound cap + 1
        var exact = map.ExactBranchNumber(5);
        Assert.True(exact.IsExact);
        Assert.Equal(5, exact.Value);
        Assert.NotEqual(UInt128.Zero, exact.InputWitness);
        Assert.Equal(5, BinaryLinearMap128.ByteWeight(exact.InputWitness) + BinaryLinearMap128.ByteWeight(map.Apply(exact.InputWitness)));

        var permutationOnly = Map(Permute([1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]));
        var two = permutationOnly.ExactBranchNumber(6);
        Assert.Equal(2, two.Value);
        Assert.Equal(2, BinaryLinearMap128.ByteWeight(two.InputWitness) + BinaryLinearMap128.ByteWeight(permutationOnly.Apply(two.InputWitness)));
    }

    [Fact]
    public void Non_invertible_maps_and_bad_arguments_are_rejected_and_results_are_defensive_copies()
    {
        var columns = new UInt128[128];
        for (var p = 0; p < 128; p++)
        {
            columns[p] = UInt128.One << p;
        }

        columns[5] = columns[4];
        var singular = BinaryLinearMap128.FromColumns(columns);
        Assert.False(singular.IsInvertible);
        Assert.Equal(127, singular.Rank);
        Assert.Throws<InvalidOperationException>(() => singular.ExactBranchNumber(3));
        Assert.Throws<ArgumentException>(() => BinaryLinearMap128.FromColumns(new UInt128[127]));
        var map = Map();
        Assert.Throws<ArgumentOutOfRangeException>(() => map.ExactBranchNumber(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => map.ExactBranchNumber(BinaryLinearMap128.MaxCap + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => map.ExactBranchNumber(17));
        Assert.Throws<ArgumentNullException>(() => BinaryLinearMap128.FromRound(null!));

        var copy = map.Columns;
        copy[0] = 0;
        Assert.Equal(UInt128.One, map.Columns[0]);
        var rows = map.Rows;
        rows[0] = 0;
        Assert.Equal(UInt128.One, map.Rows[0]);
    }

    [Fact]
    public void Concurrent_use_of_one_instance_gives_identical_results()
    {
        var map = BinaryLinearMap128.FromRound(CipherProfileGeneratorV3.Generate(new byte[32]).Rounds[0]);
        var expected = map.ByteDependency();
        var expectedHist = map.SingleByteWeightHistogram();
        Parallel.For(0, 16, _ =>
        {
            Assert.Equal(expected, map.ByteDependency());
            Assert.Equal(expectedHist, map.SingleByteWeightHistogram());
            Assert.Equal(map.Columns, map.Transpose().Transpose().Columns);
        });
    }

    [Fact]
    public void Pair_counts_for_the_cost_estimate()
    {
        Assert.Equal(16L * 16, BinaryLinearMap128.PairCount(2)); // (1,1)
        Assert.Equal(1_119_232, BinaryLinearMap128.PairCount(6));
        Assert.True(BinaryLinearMap128.PairCount(5) > BinaryLinearMap128.PairCount(4));
    }
}
