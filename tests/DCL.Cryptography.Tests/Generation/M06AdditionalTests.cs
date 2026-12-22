// Additional M06 tests that close the gaps found by the M06 mutation run (docs/crypto/data/m06_mutations_summary.md). Each test names the mutants it kills.
using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

public sealed class M06AdditionalTests
{
    private static readonly byte[] Identity8 = [1, 2, 4, 8, 16, 32, 64, 128];

    /// <summary>Kills V03 (TransformationsPerRound 5 -> 4; the constant is otherwise unused).</summary>
    [Fact]
    public void Public_constants_of_generator_V4_are_pinned()
    {
        Assert.Equal(4, CipherProfileGeneratorV4.Version);
        Assert.Equal(32, CipherProfileGeneratorV4.SeedLength);
        Assert.Equal(8, CipherProfileGeneratorV4.RoundCount);
        Assert.Equal(5, CipherProfileGeneratorV4.TransformationsPerRound);
        Assert.Equal(128, CipherProfileGeneratorV4.MaxCandidateAttempts);
        Assert.Equal(4, CipherProfileGeneratorV4.MaxFreshSeedAttempts);
    }

    /// <summary>Kills V06 (retry filter widened to every exception: the final exception type is the same, only the number of factory calls differs).</summary>
    [Fact]
    public void Generate_fresh_does_not_retry_exceptions_other_than_generation_exhaustion()
    {
        var calls = 0;
        Assert.Throws<InvalidOperationException>(() => CipherProfileGeneratorV4.GenerateFresh(
            () =>
            {
                calls++;
                return new byte[32];
            },
            _ => throw new InvalidOperationException()));
        Assert.Equal(1, calls);
    }

    /// <summary>Kills V13 (provenance always true after the cheap pre-checks): version 4 and a 32-byte seed but foreign rounds must be rejected.</summary>
    [Fact]
    public void Provenance_rejects_a_version_4_profile_whose_rounds_do_not_belong_to_its_seed()
    {
        var seedA = SHA256.HashData("proposed-a"u8);
        var seedB = SHA256.HashData("proposed-b"u8);
        var genuine = CipherProfileGeneratorV4.Generate(seedA);
        var other = CipherProfileGeneratorV4.Generate(seedB);
        Assert.True(CipherProfileGeneratorV4.MatchesGeneratedProfile(genuine));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(new CipherProfile(4, seedA, other.Rounds.ToArray())));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(new CipherProfile(4, seedB, genuine.Rounds.ToArray())));
    }

    /// <summary>Kills V32 (seed length check relaxed to '&lt;').</summary>
    [Fact]
    public void Generate_rejects_seeds_that_are_too_long_or_empty()
    {
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV4.Generate(new byte[33]));
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV4.Generate(new byte[64]));
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV4.Generate(ReadOnlySpan<byte>.Empty));
    }

    /// <summary>Kills V21, V22 and A37 (rejection statistics never asserted): round 1 has 1 rejected matrix A, 2 rejected matrices B and 1 rejected rotation candidate.</summary>
    [Fact]
    public void Statistics_count_rejected_candidates_by_kind()
    {
        byte[] Round(int aRejected, int bRejected, int rotRejected) => Scripts.Concat(
            Enumerable.Repeat(new byte[8], aRejected).SelectMany(x => x).ToArray(), Identity8,
            Enumerable.Repeat(new byte[8], bRejected).SelectMany(x => x).ToArray(), Identity8,
            [0, 0], new byte[24],
            Enumerable.Repeat(new byte[4], rotRejected).SelectMany(x => x).ToArray(), [1, 0, 0, 0],
            new byte[8], [0, 0]);

        var script = Round(1, 2, 1).Concat(Enumerable.Range(0, 7).SelectMany(_ => Round(0, 0, 0))).ToArray();
        var source = new ListSource(script);
        CipherProfileGeneratorV4.Generate(new byte[32], source, out var stats);
        Assert.Equal(1, stats.MatrixARejections);
        Assert.Equal(2, stats.MatrixBRejections);
        Assert.Equal(1, stats.RotationRejections);
        Assert.Equal(script.Length, source.Consumed);
    }

    /// <summary>Kills V29 and V30 (candidate cap 127 / 129): exactly 127 rejected candidates are tolerated, the 128th rejection throws after exactly 128 * 4 bytes.</summary>
    [Fact]
    public void The_rotation_candidate_cap_is_exactly_128()
    {
        var script = new byte[127 * 4].Concat(new byte[] { 1, 0, 0, 0 }).ToArray();
        var rotation = new byte[4];
        Assert.Equal(127, CipherProfileGeneratorV4.DrawAlignedRotation(new ListSource(script), rotation));
        Assert.Equal(new byte[] { 8, 0, 0, 0 }, rotation);

        var zeros = new CyclicSource([0]);
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV4.DrawAlignedRotation(zeros, new byte[4]));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, e.Failure);
        Assert.Equal(128 * 4, zeros.Consumed);
    }

    /// <summary>Kills C01 (destination length check dropped; a too-long destination was silently accepted and a short one threw IndexOutOfRange).</summary>
    [Fact]
    public void Column_complete_draw_requires_a_16_byte_destination()
    {
        Assert.Throws<ArgumentException>(() => ColumnCompletePermutation.Draw(new CyclicSource([0]), new byte[17]));
        Assert.Throws<ArgumentException>(() => ColumnCompletePermutation.Draw(new CyclicSource([0]), new byte[15]));
    }

    /// <summary>
    /// Kills C13 (duplicate check dropped: p[4o+s] = 4s has a count matrix of all ones but is not a permutation) and C14 (range check dropped: value 16 would index past the seen buffer).
    /// </summary>
    [Fact]
    public void Column_complete_check_rejects_repeated_and_out_of_range_values_even_when_the_count_matrix_is_all_ones()
    {
        var repeated = Enumerable.Range(0, 16).Select(i => (byte)(4 * (i % 4))).ToArray();
        Assert.False(ColumnCompletePermutation.IsColumnComplete(repeated));

        var outOfRange = GeneratorV4Tests.AesShiftRows();
        outOfRange[0] = 16;
        Assert.False(ColumnCompletePermutation.IsColumnComplete(outOfRange));
        outOfRange[0] = 255;
        Assert.False(ColumnCompletePermutation.IsColumnComplete(outOfRange));
    }

    /// <summary>Kills A14 (PermuteMask applying the inverse permutation): bit i of the result is bit p[i] of the mask.</summary>
    [Fact]
    public void Permute_mask_moves_bit_p_of_i_to_position_i()
    {
        var p = GeneratorV4Tests.AesShiftRows();
        for (var b = 0; b < 16; b++)
        {
            var expected = 1 << Array.IndexOf(p, (byte)b);
            Assert.Equal(expected, ByteSupportTrailAnalyzer.PermuteMask(1 << b, p));
        }

        Assert.Equal(0xFFFF, ByteSupportTrailAnalyzer.PermuteMask(0xFFFF, p));
        Assert.Equal(0, ByteSupportTrailAnalyzer.PermuteMask(0, p));
    }

    /// <summary>Kills A01, A02 and A03 (alignment modulus, rotation direction, bytes-per-8-bits).</summary>
    [Fact]
    public void Aligned_rotations_become_the_expected_byte_permutation_and_other_amounts_give_null()
    {
        // Little-endian rotate left by 8 * m: byte k of the result is byte (k - m) mod 4 of the input.
        Assert.Equal(new byte[] { 3, 0, 1, 2, 6, 7, 4, 5, 9, 10, 11, 8, 12, 13, 14, 15 }, ByteLayer.RotationAsBytePermutation([8, 16, 24, 0]));
        Assert.Equal(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray(), ByteLayer.RotationAsBytePermutation([0, 0, 0, 0]));
        Assert.Null(ByteLayer.RotationAsBytePermutation([4, 0, 0, 0]));
        Assert.Null(ByteLayer.RotationAsBytePermutation([0, 0, 0, 12]));
        Assert.Null(ByteLayer.RotationAsBytePermutation([0, 1, 0, 0]));
        Assert.Null(ByteLayer.RotationAsBytePermutation([0, 0, 31, 0]));
    }

    /// <summary>Kills A04, A05, A06 (composition order of the stages before / after MIX) and again A02: the byte layer must reproduce the true support of the real linear layer.</summary>
    [Fact]
    public void The_byte_layer_reproduces_the_exact_output_support_of_the_real_layer_for_every_single_active_byte()
    {
        for (var s = 0; s < 12; s++)
        {
            var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes("support-" + s)));
            foreach (var round in profile.Rounds)
            {
                var layer = ByteLayer.FromRound(round)!;
                var map = BinaryLinearMap128.FromRound(round);
                for (var b = 0; b < 16; b++)
                {
                    var state = new byte[16];
                    state[b] = 1;
                    var real = map.Apply(BinaryLinearMap128.Pack(state));
                    var realMask = 0;
                    for (var i = 0; i < 16; i++)
                    {
                        if (((real >> (8 * i)) & 0xFF) != UInt128.Zero)
                        {
                            realMask |= 1 << i;
                        }
                    }

                    var y = ByteSupportTrailAnalyzer.PermuteMask(1 << b, layer.PermutationBefore);
                    var column = int.TrailingZeroCount(y) / 4; // the MIX column that receives the single active byte becomes fully active (all Cauchy entries are non-zero)
                    var expected = ByteSupportTrailAnalyzer.PermuteMask(15 << (4 * column), layer.PermutationAfter);
                    Assert.Equal(expected, realMask);
                }
            }
        }
    }

    /// <summary>Kills A08 (a layer without a mixing stage accepted).</summary>
    [Fact]
    public void A_round_without_a_mixing_stage_has_no_byte_layer()
    {
        var round = CipherProfileGeneratorV4.Generate(SHA256.HashData("nomix"u8)).Rounds[0];
        var withoutMix = new RoundDefinition(round.Transformations.Where(d => d.Type != TransformationType.MixColumnsGf256).ToArray());
        Assert.Null(ByteLayer.FromRound(withoutMix));
        Assert.NotNull(ByteLayer.FromRound(round));
    }

    /// <summary>Kills A33 and A34 (argument checks removed; a NullReferenceException would be thrown instead).</summary>
    [Fact]
    public void Analyzer_entry_points_reject_null_arguments()
    {
        Assert.Throws<ArgumentNullException>(() => ByteSupportTrailAnalyzer.Minimum(null!));
        Assert.Throws<ArgumentNullException>(() => ByteLayer.FromRound(null!));
    }
}
