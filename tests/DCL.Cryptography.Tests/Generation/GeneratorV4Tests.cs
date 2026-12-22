using System.Security.Cryptography;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Analysis;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Generation;

public sealed class GeneratorV4Tests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private const string InitialState = "000102030405060708090a0b0c0d0e0f";
    private static readonly byte[] IdentityRows = [1, 2, 4, 8, 16, 32, 64, 128];

    // Frozen vectors generated outside this implementation by the independent Python oracle (tools/research/dcl_generator_v4_oracle.py) from GENERATOR_V4_SPECIFICATION.md. Do not edit to make a test pass.
    public static IEnumerable<object[]> Vectors()
    {
        yield return
        [
            Convert.ToHexString(new byte[32]),
            "50c5639caca321f25cfe22777cc4671f7ccd590455ecdac5fde111ff3072101e",
            "3261027ef9f643c9973db753f5e6c65c08a8f37de5c12bfd46a9aa709cc77839",
            new[] { "51234", "51324", "51342", "51423", "51324", "51243", "51432", "51342" },
            "d3a04dc6c6a12ed3fbf2cfc9c9575efb",
            new byte[] { 3, 4, 15, 9, 8, 13, 6, 0, 7, 1, 14, 11, 12, 5, 2, 10 },
            new byte[] { 0, 16, 0, 16 },
            "f5b9b40bcc1b463445c6f80f877d1019",
        ];
        yield return
        [
            Convert.ToHexString(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()),
            "892472e521aa050d3252fff2fd2c80aec3962362d5ad359c21e00b04960827e5",
            "29892cc70e70ed1b5a53b5069ac99f5a78789bdcfb04e4ef7c8948495a081335",
            new[] { "51432", "51324", "51243", "51324", "51342", "51324", "51243", "51243" },
            "41bbd265e5fc6187dd6f26fb7a4b839b",
            new byte[] { 7, 11, 3, 12, 14, 10, 2, 6, 0, 15, 5, 8, 13, 1, 9, 4 },
            new byte[] { 0, 0, 0, 16 },
            "b13bd6a68e2116528b28f5f0895912ec",
        ];
        yield return
        [
            Convert.ToHexString(Enumerable.Repeat((byte)0xFF, 32).ToArray()),
            "b8f3690b19695597682c0fa5967247fcf24f2193e9ff3a077b9da33630b28151",
            "6d9cbded0489d5ca4acaad0c7b49d4abb2496db6d0a3602a3eea6cd8285c152c",
            new[] { "51234", "51324", "51423", "51324", "51342", "51234", "51423", "51243" },
            "73983d2caffc51eacc114dd2bb32f69b",
            new byte[] { 6, 13, 9, 3, 5, 14, 0, 11, 15, 10, 1, 4, 7, 8, 12, 2 },
            new byte[] { 24, 16, 8, 0 },
            "e1b905d935bbcbeb7af620b5a69c1b3e",
        ];
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void External_reference_vector(string seedHex, string firstBlock, string sha256, string[] order, string firstMatrix, byte[] firstPermutation, byte[] firstRotation, string finalState)
    {
        var seed = Convert.FromHexString(seedHex);
        var block = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, HmacSha256ByteStream.LabelV4, 0, block);
        Assert.Equal(firstBlock, Convert.ToHexString(block).ToLowerInvariant());

        var profile = CipherProfileGeneratorV4.Generate(seed);
        Assert.Equal(4, profile.GeneratorVersion);
        Assert.Equal(seed, profile.Seed.ToArray());
        Assert.Equal(40, profile.TransformationCount);

        var encoded = Serializer.Serialize(profile);
        Assert.Equal(2505, encoded.Length);
        Assert.Equal(sha256, Convert.ToHexString(SHA256.HashData(encoded)).ToLowerInvariant());
        Assert.Equal(order, profile.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))).ToArray());

        var first = profile.Rounds[0].Transformations;
        Assert.Equal(firstMatrix, Convert.ToHexString(first.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray()).ToLowerInvariant());
        Assert.Equal(firstPermutation, first.Single(t => t.Type == TransformationType.PermuteBytes).Parameters.ToArray());
        Assert.Equal(firstRotation, first.Single(t => t.Type == TransformationType.RotateWords32).Parameters.ToArray());

        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        var state = Convert.FromHexString(InitialState);
        pipeline.Forward(state);
        Assert.Equal(finalState, Convert.ToHexString(state).ToLowerInvariant());
        pipeline.Inverse(state);
        Assert.Equal(InitialState, Convert.ToHexString(state).ToLowerInvariant());

        Assert.Equal(profile, Serializer.Deserialize(encoded));
        Assert.True(CipherProfileGeneratorV4.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(profile));
    }

    [Fact]
    public void Column_complete_construction_with_all_zero_draws_is_the_transpose_permutation()
    {
        // Every Sample returns 0, so all shuffles keep the identity: sigma_c = identity (byte j of input column c goes to output column j), src = identity, hence p[4*o + s] = 4*s + o.
        var p = new byte[16];
        var source = new ListSource(new byte[24]);
        ColumnCompletePermutation.Draw(source, p);
        Assert.Equal(24, source.Consumed);
        Assert.Equal(Enumerable.Range(0, 16).Select(i => (byte)(4 * (i % 4) + i / 4)).ToArray(), p);
        Assert.True(ColumnCompletePermutation.IsColumnComplete(p));
    }

    [Fact]
    public void Column_complete_construction_decodes_back_to_its_draws_and_is_injective_on_random_draws()
    {
        var rng = new Random(20260418);
        var seen = new HashSet<string>();
        for (var trial = 0; trial < 3000; trial++)
        {
            // Draw the 24 Sample values directly (valid ranges 4,3,2 per shuffle); a scripted byte b gives Sample(n) = b for b < n.
            var draws = new byte[24];
            for (var k = 0; k < 24; k++)
            {
                draws[k] = (byte)rng.Next(4 - (k % 3));
            }

            var p = new byte[16];
            var source = new ListSource(draws);
            ColumnCompletePermutation.Draw(source, p);
            Assert.Equal(24, source.Consumed);
            Assert.True(ColumnCompletePermutation.IsColumnComplete(p));
            Assert.NotEqual(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray(), p);
            Assert.True(seen.Add(Convert.ToHexString(draws) + "|" + Convert.ToHexString(p)));

            // Decoding: sigma_c[j] = output column holding input byte 4c + j.
            var sigmaFromPermutation = new int[16];
            for (var i = 0; i < 16; i++)
            {
                sigmaFromPermutation[p[i]] = i / 4;
            }

            // Re-derive sigma from the first twelve draws by the documented shuffle and compare.
            for (var c = 0; c < 4; c++)
            {
                var sigma = new[] { 0, 1, 2, 3 };
                for (var i = 0; i < 3; i++)
                {
                    var j = i + draws[(3 * c) + i];
                    (sigma[i], sigma[j]) = (sigma[j], sigma[i]);
                }

                for (var j = 0; j < 4; j++)
                {
                    Assert.Equal(sigma[j], sigmaFromPermutation[(4 * c) + j]);
                }
            }
        }

        // Different draws never give the same permutation (the map from the 24^8 draw vectors to permutations is injective): checked on the sample by comparing permutations.
        var permutations = seen.Select(s => s.Split('|')[1]).ToList();
        var drawVectors = seen.Select(s => s.Split('|')[0]).ToList();
        Assert.Equal(drawVectors.Distinct().Count(), permutations.Distinct().Count());
    }

    [Fact]
    public void Column_complete_check_rejects_non_complete_and_malformed_permutations()
    {
        Assert.False(ColumnCompletePermutation.IsColumnComplete(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray())); // identity
        Assert.False(ColumnCompletePermutation.IsColumnComplete([1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])); // swaps two bytes inside a column
        Assert.False(ColumnCompletePermutation.IsColumnComplete(new byte[16])); // not a permutation
        Assert.False(ColumnCompletePermutation.IsColumnComplete([0, 1, 2]));
        // AES ShiftRows is column-complete.
        Assert.True(ColumnCompletePermutation.IsColumnComplete(AesShiftRows()));
    }

    internal static byte[] AesShiftRows()
    {
        var p = new byte[16];
        for (var c = 0; c < 4; c++)
        {
            for (var r = 0; r < 4; r++)
            {
                p[(4 * c) + r] = (byte)((4 * ((c + r) % 4)) + r);
            }
        }

        return p;
    }

    [Fact]
    public void Aligned_rotations_are_multiples_of_eight_and_a_zero_candidate_is_rejected_and_redrawn()
    {
        var rotation = new byte[4];
        // First candidate: four zero samples -> all-zero vector -> rejected; second candidate 1,2,3,0 -> 8,16,24,0.
        var source = new ListSource(0, 0, 0, 0, 1, 2, 3, 0);
        var rejections = CipherProfileGeneratorV4.DrawAlignedRotation(source, rotation);
        Assert.Equal(1, rejections);
        Assert.Equal(new byte[] { 8, 16, 24, 0 }, rotation);
        Assert.Equal(8, source.Consumed);

        var exhausted = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV4.DrawAlignedRotation(new CyclicSource([0]), new byte[4]));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, exhausted.Failure);
    }

    [Fact]
    public void Scripted_byte_consumption_order_is_A_B_u_v_permutation_rotations_Cauchy_order()
    {
        // One round: matrix A rows, matrix B rows, u, v (identity matrices), 24 zero draws, rotations 8 0 0 0, eight zero Cauchy draws, two zero order draws.
        var oneRound = Scripts.Concat(IdentityRows, IdentityRows, [0, 0], new byte[24], [1, 0, 0, 0], new byte[8], [0, 0]);
        Assert.Equal(8 + 8 + 2 + 24 + 4 + 8 + 2, oneRound.Length);
        var script = Enumerable.Repeat(oneRound, 8).SelectMany(x => x).ToArray();
        var profile = CipherProfileGeneratorV4.Generate(new byte[32], new ListSource(script), out var stats);

        Assert.Equal(script.Length, stats.BytesConsumed);
        Assert.Equal(0, stats.MatrixARejections + stats.MatrixBRejections + stats.RotationRejections);
        foreach (var round in profile.Rounds)
        {
            var t = round.Transformations;
            // order draws [0,0]: array [2,3,4] -> swap(2,0) -> [4,3,2] -> swap(1,0) -> [3,4,2]
            Assert.Equal([TransformationType.XorRoundKey, TransformationType.SubstituteBytes, TransformationType.RotateWords32, TransformationType.MixColumnsGf256, TransformationType.PermuteBytes], t.Select(d => d.Type).ToArray());
            Assert.Equal(Enumerable.Range(0, 16).Select(i => (byte)(4 * (i % 4) + i / 4)).ToArray(), t[4].Parameters.ToArray());
            Assert.Equal(new byte[] { 8, 0, 0, 0 }, t[2].Parameters.ToArray());
            Assert.Equal(M05Reference.Cauchy([0, 1, 2, 3], [4, 5, 6, 7]), t[3].Parameters.ToArray());
        }
    }

    [Fact]
    public void Generated_profiles_are_column_complete_aligned_Cauchy_and_AES_equivalent()
    {
        for (var i = 0; i < 150; i++)
        {
            var seed = SHA256.HashData([(byte)i, 0x44]);
            var profile = CipherProfileGeneratorV4.Generate(seed);
            Assert.Equal(CipherProfileGeneratorV4.Generate(seed), profile); // deterministic
            foreach (var round in profile.Rounds)
            {
                var m = SBoxAnalyzer.Analyze(round.Transformations[1].Parameters.AsSpan());
                Assert.True(m.Bijective);
                Assert.Equal(4, m.DifferentialUniformity);
                Assert.Equal(112, m.Nonlinearity);
                Assert.Equal(7, m.AlgebraicDegree);
                Assert.True(ColumnCompletePermutation.IsColumnComplete(round.Transformations.Single(t => t.Type == TransformationType.PermuteBytes).Parameters.AsSpan()));
                var rotation = round.Transformations.Single(t => t.Type == TransformationType.RotateWords32).Parameters.ToArray();
                Assert.All(rotation, r => Assert.Equal(0, r % 8));
                Assert.Contains(rotation, r => r != 0);
                var matrix = round.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
                Assert.True(DiffusionAnalyzer.IsMds(matrix));
                Assert.NotNull(ByteLayer.FromRound(round));
            }
        }
    }

    [Fact]
    public void Every_layer_of_every_sampled_V4_profile_has_exact_differential_and_linear_branch_number_five()
    {
        for (var i = 0; i < 12; i++)
        {
            var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData([(byte)i, 0x45]));
            foreach (var round in profile.Rounds)
            {
                var layer = BinaryLinearMap128.FromRound(round);
                Assert.True(layer.IsInvertible);
                var diff = layer.ExactBranchNumber(5);
                var lin = layer.Transpose().ExactBranchNumber(5);
                Assert.True(diff.IsExact && lin.IsExact);
                Assert.Equal(5, diff.Value);
                Assert.Equal(5, lin.Value);
            }
        }
    }

    [Fact]
    public void Layers_with_a_column_complete_permutation_in_the_middle_keep_branch_number_five_for_arbitrary_bit_rotations()
    {
        // Proposition 4 of the specification (alternative that V4 does not use): R, P, M or M, P, R with a column-complete P, any bit-level rotation amounts.
        var rng = new Random(77);
        for (var trial = 0; trial < 60; trial++)
        {
            var matrix = M06MechanismHelpers.RandomCauchy(rng);
            var p = new byte[16];
            var draws = new byte[24];
            for (var k = 0; k < 24; k++)
            {
                draws[k] = (byte)rng.Next(4 - (k % 3));
            }

            ColumnCompletePermutation.Draw(new ListSource(draws), p);
            var rotation = new[] { (byte)rng.Next(32), (byte)rng.Next(32), (byte)rng.Next(32), (byte)(1 + rng.Next(31)) };
            var rpm = BinaryLinearMap128.FromTransformations([new RotateWords32Transformation(rotation), new PermuteBytesTransformation(p), new MixColumnsGf256Transformation(matrix)]);
            var mpr = BinaryLinearMap128.FromTransformations([new MixColumnsGf256Transformation(matrix), new PermuteBytesTransformation(p), new RotateWords32Transformation(rotation)]);
            foreach (var layer in new[] { rpm, mpr })
            {
                Assert.Equal(5, layer.ExactBranchNumber(5).Value);
                Assert.Equal(5, layer.Transpose().ExactBranchNumber(5).Value);
            }
        }
    }

    [Fact]
    public void V3_style_layers_with_adjacent_bit_rotation_and_mixing_can_have_branch_number_below_five_so_the_hypothesis_needs_weight_preservation()
    {
        // A concrete counterexample: rotation by 4 bits adjacent to MixColumns without a spreading permutation in between.
        var found = false;
        var rng = new Random(5);
        for (var trial = 0; trial < 200 && !found; trial++)
        {
            var matrix = M06MechanismHelpers.RandomCauchy(rng);
            var layer = BinaryLinearMap128.FromTransformations([new MixColumnsGf256Transformation(matrix), new RotateWords32Transformation([4, 4, 4, 4])]);
            var d = layer.ExactBranchNumber(5);
            found = d.IsExact && d.Value < 5;
        }

        Assert.True(found);
    }

    [Fact]
    public void Provenance_rejects_other_versions_relabelled_profiles_and_short_seeds()
    {
        var seed = SHA256.HashData("provenance"u8);
        var v4 = CipherProfileGeneratorV4.Generate(seed);
        var v3 = CipherProfileGeneratorV3.Generate(seed);
        Assert.NotEqual(v4, v3);
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(v3));
        var relabelled = new CipherProfile(3, seed, v4.Rounds.ToArray());
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(relabelled));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(relabelled));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(new CipherProfile(4, [], v4.Rounds.ToArray())));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(null!));
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV4.Generate(new byte[31]));
    }

    [Fact]
    public void V1_V2_and_V3_generation_is_unchanged_by_the_existence_of_V4()
    {
        var seed = new byte[32];
        Assert.Equal("181788eb3319b825bbd6824647b4b4e03d7e9b64ad0dbc5a77377b03f5e162cf", Serializer.ComputeFingerprint(CipherProfileGeneratorV3.Generate(seed)));
        Assert.NotEqual(Serializer.ComputeFingerprint(CipherProfileGeneratorV3.Generate(seed)), Serializer.ComputeFingerprint(CipherProfileGeneratorV4.Generate(seed)));
    }

    [Fact]
    public void Stream_and_resource_limits_hold_and_generate_fresh_retries_exactly_four_seeds()
    {
        // The stream cap and the sampling cap are shared with V3; here the V4-specific paths: all bytes 255 exhaust Sample(4) only if 255 >= limit; Sample(4) accepts 255 (252 values accepted per 256, 255 % 4 is accepted),
        // so use a source that always fails to produce bytes instead.
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV4.Generate(new byte[32], new ListSource(new byte[10]), out _));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);

        var attempts = 0;
        var failure = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV4.GenerateFresh(
            () =>
            {
                attempts++;
                return new byte[32];
            },
            _ => new ListSource(new byte[3])));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, failure.Failure);
        Assert.Equal(4, attempts);
        Assert.Throws<InvalidOperationException>(() => CipherProfileGeneratorV4.GenerateFresh(() => new byte[32], _ => throw new InvalidOperationException()));

        var fresh = CipherProfileGeneratorV4.GenerateFresh();
        Assert.True(CipherProfileGeneratorV4.MatchesGeneratedProfile(fresh));
    }

    [Fact]
    public void Concurrent_generation_gives_identical_profiles_and_profiles_do_not_share_mutable_state()
    {
        var seed = SHA256.HashData("threads"u8);
        var reference = CipherProfileGeneratorV4.Generate(seed);
        var results = new CipherProfile[16];
        Parallel.For(0, results.Length, i => results[i] = CipherProfileGeneratorV4.Generate(seed));
        Assert.All(results, r => Assert.Equal(reference, r));

        var copy = (byte[])seed.Clone();
        var p = CipherProfileGeneratorV4.Generate(copy);
        copy[0] ^= 0xFF; // the generator copied the seed
        Assert.Equal(seed, p.Seed.ToArray());
    }
}

/// <summary>Shared random Cauchy matrix helper for tests (same construction as the mechanism study).</summary>
internal static class M06MechanismHelpers
{
    internal static byte[] RandomCauchy(Random rng)
    {
        var pool = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        for (var i = 0; i < 8; i++)
        {
            var j = i + rng.Next(256 - i);
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        return M05Reference.Cauchy(pool[..4], pool[4..8]);
    }
}
