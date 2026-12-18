using System.Security.Cryptography;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Analysis;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;
using static DCL.Cryptography.Tests.Generation.Scripts;

namespace DCL.Cryptography.Tests.Generation;

public sealed class GeneratorV3Tests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Seed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] IdentityRows = [1, 2, 4, 8, 16, 32, 64, 128];
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private const string InitialState = "000102030405060708090a0b0c0d0e0f";

    // Frozen external vectors, generated outside this implementation by an independent Python script from the written specification. Do not edit to make a test pass.
    public static IEnumerable<object[]> Vectors()
    {
        yield return
        [
            "A", Convert.ToHexString(new byte[32]),
            "859255c37aa966a2b4ede256c2590c3a5286af49e4776c4a0e8543f177f2b005",
            "181788eb3319b825bbd6824647b4b4e03d7e9b64ad0dbc5a77377b03f5e162cf",
            new[] { "51234", "51324", "51243", "51432", "51423", "51432", "51234", "51234" },
            "13890a409c308862b8790f3490c0bd9b",
            "35ce2ffd174834e5e2b98a08d13a6629",
        ];
        yield return
        [
            "B", Convert.ToHexString(Seed),
            "ee2b81c96be176a2d9e0305b985c30f5d09fb659d8c8399d53a5140086bc5e5a",
            "f7b64d67ecd0eaa720812314e39484adace8378be49b2d8ab6f351b54ac4691c",
            new[] { "51342", "51432", "51342", "51324", "51324", "51342", "51324", "51342" },
            "5d93d5f93e94210a73cb1f4646102f73",
            "d4dc2d1a9e1f80e5af21550edc38d3a0",
        ];
        yield return
        [
            "C", Convert.ToHexString(Enumerable.Repeat((byte)0xFF, 32).ToArray()),
            "0a9a45c979340081a72d79c5f002a2e76c916f648d7853e63fdf00a7b7623319",
            "c4905292b1bcea65e937dfac2835ba105f06338bc5bbbbef35a84aad75f0eaea",
            new[] { "51423", "51234", "51342", "51324", "51243", "51342", "51324", "51432" },
            "bd4e84321639abe9aa69f2777bca30c1",
            "8af72e84b87f4b0fa551b7d9aaf3f267",
        ];
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void External_reference_vector(string name, string seedHex, string firstBlock, string sha256, string[] order, string firstMatrix, string finalState)
    {
        Assert.NotEmpty(name);
        var seed = Convert.FromHexString(seedHex);

        var block = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, HmacSha256ByteStream.LabelV3, 0, block);
        Assert.Equal(firstBlock, Convert.ToHexString(block).ToLowerInvariant());

        var profile = CipherProfileGeneratorV3.Generate(seed);
        Assert.Equal(3, profile.GeneratorVersion);
        Assert.Equal(seed, profile.Seed.ToArray());
        Assert.Equal(8, profile.Rounds.Length);
        Assert.Equal(40, profile.TransformationCount);
        Assert.All(profile.Rounds, r => Assert.Equal(TransformationType.XorRoundKey, r.Transformations[0].Type));

        var encoded = Serializer.Serialize(profile);
        Assert.Equal(2505, encoded.Length);
        Assert.Equal(sha256, Convert.ToHexString(SHA256.HashData(encoded)).ToLowerInvariant());
        Assert.Equal(sha256, Serializer.ComputeFingerprint(profile));
        Assert.Equal(order, profile.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))).ToArray());

        var firstMixing = profile.Rounds[0].Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
        Assert.Equal(firstMatrix, Convert.ToHexString(firstMixing).ToLowerInvariant());

        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        var state = Convert.FromHexString(InitialState);
        pipeline.Forward(state);
        Assert.Equal(finalState, Convert.ToHexString(state).ToLowerInvariant());
        pipeline.Inverse(state);
        Assert.Equal(InitialState, Convert.ToHexString(state).ToLowerInvariant());

        Assert.Equal(profile, Serializer.Deserialize(encoded));
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(profile));
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Every_V3_round_has_an_AES_equivalent_table_and_a_Cauchy_MDS_matrix_and_inverse_execution_recovers_each_step(string name, string seedHex, string firstBlock, string sha256, string[] order, string firstMatrix, string finalState)
    {
        Assert.False(string.IsNullOrEmpty(name + firstBlock + sha256 + firstMatrix + finalState));
        Assert.Equal(8, order.Length);
        var profile = CipherProfileGeneratorV3.Generate(Convert.FromHexString(seedHex));

        foreach (var round in profile.Rounds)
        {
            var m = SBoxAnalyzer.Analyze(round.Transformations[1].Parameters.AsSpan());
            Assert.True(m.Bijective);
            Assert.Equal(4, m.DifferentialUniformity);
            Assert.Equal(112, m.Nonlinearity);
            Assert.Equal(7, m.AlgebraicDegree);

            var matrix = round.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
            Assert.True(DiffusionAnalyzer.IsMds(matrix));
            Assert.True(M05Reference.AllMinorsNonzero(matrix, out var count));
            Assert.Equal(69, count);
            Assert.Equal(5, DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value);
            Assert.Equal(5, DiffusionAnalyzer.LinearBranchNumber(matrix).Value);
            Assert.All(matrix, b => Assert.NotEqual(0, b));
        }

        var steps = new List<IReversibleTransformation>();
        var keyIndex = 0;
        foreach (var d in profile.Rounds.SelectMany(r => r.Transformations))
        {
            steps.Add(d.Type switch
            {
                TransformationType.SubstituteBytes => new SubstituteBytesTransformation(d.Parameters.AsSpan()),
                TransformationType.PermuteBytes => new PermuteBytesTransformation(d.Parameters.AsSpan()),
                TransformationType.RotateWords32 => new RotateWords32Transformation(d.Parameters.AsSpan()),
                TransformationType.MixColumnsGf256 => new MixColumnsGf256Transformation(d.Parameters.AsSpan()),
                _ => new XorRoundKeyTransformation(Subkeys.AsSpan(16 * keyIndex++, 16)),
            });
        }

        try
        {
            var states = new List<byte[]> { Convert.FromHexString(InitialState) };
            foreach (var step in steps)
            {
                var next = (byte[])states[^1].Clone();
                step.Forward(next);
                states.Add(next);
            }

            for (var i = steps.Count - 1; i >= 0; i--)
            {
                var back = (byte[])states[i + 1].Clone();
                steps[i].Inverse(back);
                Assert.Equal(states[i], back);
            }
        }
        finally
        {
            foreach (var step in steps)
            {
                (step as IDisposable)?.Dispose();
            }
        }
    }

    [Fact]
    public void V1_and_V2_remain_byte_for_byte_identical_to_their_frozen_reference_fingerprints()
    {
        var zero = new byte[32];
        Assert.Equal("b1e93010bbecbfefd87ce8e512829361bdfef275388a44e52afce9f86584c819", Serializer.ComputeFingerprint(CipherProfileGeneratorV2.Generate(zero)));
        Assert.Equal("ada3845366bd8c68f9ff3ed4e0b809d2c8b05b73986d8a8f37314fe5b4b7a5ab", Serializer.ComputeFingerprint(CipherProfileGeneratorV2.Generate(Enumerable.Repeat((byte)0xFF, 32).ToArray())));
        Assert.Equal("b681a5edcf0a34cdc107d114e0c7970b71e297acd99a82ceacaff80518457ac2", Serializer.ComputeFingerprint(CipherProfileGeneratorV2.Generate(Seed)));
        var v1 = CipherProfileGenerator.Generate(zero);
        Assert.Equal(1, v1.GeneratorVersion);
        Assert.Equal(1, CipherProfileGenerator.Version);
        Assert.Equal(2, CipherProfileGeneratorV2.Version);
        Assert.Equal(3, CipherProfileGeneratorV3.Version);
        // The V2 stream label and the V1 stream label are untouched by the V3 label.
        Assert.Equal("DCL-128/v1/profile"u8.ToArray(), HmacSha256ByteStream.Label.ToArray());
        Assert.Equal("DCL-128/v2/profile"u8.ToArray(), HmacSha256ByteStream.LabelV2.ToArray());
    }

    [Fact]
    public void The_V3_stream_label_is_exactly_the_specified_ASCII_string_and_domain_separates_from_V1_and_V2()
    {
        Assert.Equal("DCL-128/v3/profile"u8.ToArray(), HmacSha256ByteStream.LabelV3.ToArray());
        var blocks = new[] { HmacSha256ByteStream.Label.ToArray(), HmacSha256ByteStream.LabelV2.ToArray(), HmacSha256ByteStream.LabelV3.ToArray() }
            .Select(label => { var b = new byte[32]; HmacSha256ByteStream.ComputeBlock(new byte[32], label, 0, b); return Convert.ToHexString(b); }).ToArray();
        Assert.Equal(3, blocks.Distinct().Count());

        var stream = new HmacSha256ByteStream(new byte[32], HmacSha256ByteStream.LabelV3);
        Assert.Equal(Convert.FromHexString("859255c37aa966a2b4ede256c2590c3a5286af49e4776c4a0e8543f177f2b005"), Enumerable.Range(0, 32).Select(_ => stream.Next()).ToArray());
    }

    [Fact]
    public void Generation_is_deterministic_concurrent_and_version_separated()
    {
        var first = CipherProfileGeneratorV3.Generate(Seed);
        var results = new CipherProfile[16];
        Parallel.For(0, results.Length, i => results[i] = CipherProfileGeneratorV3.Generate(Seed));
        Assert.All(results, r => Assert.Equal(first, r));

        var v1 = CipherProfileGenerator.Generate(Seed);
        var v2 = CipherProfileGeneratorV2.Generate(Seed);
        Assert.NotEqual(v2, first);
        Assert.NotEqual(v1, first);
        Assert.Equal(3, new[] { Serializer.ComputeFingerprint(v1), Serializer.ComputeFingerprint(v2), Serializer.ComputeFingerprint(first) }.Distinct().Count());
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(v1));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(v2));
        Assert.Equal(CipherProfileGeneratorV2.Generate(Seed), v2); // V2 untouched
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Invalid_seed_lengths_are_rejected(int length) =>
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV3.Generate(new byte[length]));

    [Fact]
    public void The_seed_is_snapshotted_and_a_failure_leaves_later_calls_unaffected()
    {
        var seed = (byte[])Seed.Clone();
        var profile = CipherProfileGeneratorV3.Generate(seed);
        seed[0] ^= 0xFF;
        Assert.Equal(Seed, profile.Seed.ToArray());

        var failure = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), new CyclicSource([0]), out _));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, failure.Failure);
        Assert.Equal(profile, CipherProfileGeneratorV3.Generate(Seed));
    }

    private static byte[] RoundScript(byte[] a, byte[] b, byte u, byte v, byte[]? cauchySamples = null) =>
        Concat(a, b, [u, v], ZeroShuffle(16), [1, 2, 3, 4], cauchySamples ?? new byte[8], [0, 0]);

    [Fact]
    public void Bytes_are_consumed_in_the_frozen_order_A_B_u_v_permutation_rotation_eight_Cauchy_draws_order()
    {
        var rowsA = new byte[] { 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F, 0xFF };
        var script = Concat(Enumerable.Range(0, 8).Select(i => i == 0 ? RoundScript(IdentityRows, rowsA, 0x5A, 0xC3) : RoundScript(IdentityRows, IdentityRows, 0, 0)).ToArray());
        var source = new ListSource(script);

        var profile = CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), source, out var statistics);

        Assert.Equal(script.Length, source.Consumed); // no byte left over and none missing: step D consumes exactly eight samples
        Assert.Equal(new GenerationStatisticsV3(0, 0, 0, 0, 0, script.Length), statistics);
        var round0 = profile.Rounds[0];
        Assert.Equal(NaiveSBoxReference.Affine(IdentityRows, 0x5A, rowsA, 0xC3), round0.Transformations[1].Parameters.ToArray());
        Assert.Equal(ExpectedZeroShuffle(16), round0.Transformations[4].Parameters.ToArray());
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, round0.Transformations[2].Parameters.ToArray());
        // Zero samples keep the pool at 0..7: x = 0..3, y = 4..7, so M[i,j] = Inverse(i xor (4 + j)).
        Assert.Equal(M05Reference.Cauchy([0, 1, 2, 3], [4, 5, 6, 7]), round0.Transformations[3].Parameters.ToArray());
        Assert.Equal(
            [TransformationType.RotateWords32, TransformationType.MixColumnsGf256, TransformationType.PermuteBytes],
            round0.Transformations.Skip(2).Select(t => t.Type).ToArray());
    }

    [Fact]
    public void A_non_trivial_Cauchy_draw_is_placed_in_the_round_without_extra_scaling_or_rejection()
    {
        var samples = new byte[] { 200, 5, 0, 17, 196, 3, 9, 1 }; // bytes accepted by Sample(256..249)
        var script = Concat(Enumerable.Repeat(RoundScript(IdentityRows, IdentityRows, 0, 0, samples), 8).ToArray());
        var profile = CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), new ListSource(script), out var statistics);

        var pool = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        for (var i = 0; i < 8; i++)
        {
            var j = i + samples[i];
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        var expected = M05Reference.Cauchy(pool[..4], pool[4..8]);
        foreach (var round in profile.Rounds)
        {
            Assert.Equal(expected, round.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray());
        }

        Assert.Equal(0, statistics.PermutationRejections + statistics.RotationRejections + statistics.MatrixARejections + statistics.MatrixBRejections);
    }

    [Fact]
    public void Rejected_binary_matrices_permutations_and_rotations_follow_the_V2_rules_and_the_cauchy_step_is_never_rejected()
    {
        var singular = new byte[] { 1, 2, 4, 8, 16, 32, 64, 64 };
        var round = Concat(
            new byte[8], singular, IdentityRows,
            singular, IdentityRows,
            [0, 0],
            IdentityShuffle(16), ZeroShuffle(16),   // identity permutation rejected, then accepted
            new byte[] { 0, 0, 0, 0 }, [1, 2, 3, 4], // all-zero rotations rejected, then accepted
            new byte[8], [0, 0]);
        var script = Concat(Enumerable.Repeat(round, 8).ToArray());
        var source = new ListSource(script);

        CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), source, out var statistics);

        Assert.Equal(script.Length, source.Consumed);
        Assert.Equal(16, statistics.MatrixARejections);
        Assert.Equal(8, statistics.MatrixBRejections);
        Assert.Equal(8, statistics.PermutationRejections);
        Assert.Equal(8, statistics.RotationRejections);
    }

    [Theory]
    [InlineData("A")]
    [InlineData("B")]
    public void The_candidate_cap_of_128_matrices_fails_explicitly_after_exactly_128_candidates(string which)
    {
        var singular = new byte[8];
        var prefix = which == "A" ? [] : IdentityRows;
        var source = new ListSource(Concat(prefix, Concat(Enumerable.Repeat(singular, 128).ToArray()), new byte[1_000]));

        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), source, out _));

        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, e.Failure);
        Assert.Equal(prefix.Length + (128 * 8), source.Consumed);
        Assert.Equal(128, CipherProfileGeneratorV3.MaxCandidateAttempts);
        Assert.Equal(4, CipherProfileGeneratorV3.MaxFreshSeedAttempts);
        Assert.Equal(8, CipherProfileGeneratorV3.RoundCount);
        Assert.Equal(5, CipherProfileGeneratorV3.TransformationsPerRound);
        Assert.Equal(32, CipherProfileGeneratorV3.SeedLength);
    }

    [Fact]
    public void Stream_and_sampling_limits_are_preserved()
    {
        var e = Assert.Throws<ProfileGenerationException>(() =>
            CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), new HmacSha256ByteStream(Seed, HmacSha256ByteStream.LabelV3, maxBlocks: 2), out _));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
        Assert.Equal(65_536, HmacSha256ByteStream.MaxBlocks);
        Assert.Equal(1_024, BoundedSampler.MaxSampleAttempts);

        // A sample that never accepts (every byte 255 for n = 255 is above the limit) exhausts the 1,024 attempts, also inside the Cauchy draw.
        var script = Concat(IdentityRows, IdentityRows, [0, 0], ZeroShuffle(16), [1, 2, 3, 4], [0], Enumerable.Repeat((byte)255, 2_000).ToArray());
        var sampling = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), new ListSource(script), out _));
        Assert.Equal(ProfileGenerationFailure.SamplingExhausted, sampling.Failure);

        CipherProfileGeneratorV3.Generate((byte[])Seed.Clone(), new HmacSha256ByteStream(Seed, HmacSha256ByteStream.LabelV3), out var stats);
        // The 1,000 study seeds consumed at most 33 blocks (mean 22.1) and about 692 bytes on average; these bounds catch a large regression, the byte-exact order is pinned by the scripted tests and the vectors.
        Assert.InRange(stats.BlocksProduced, 8, 45);
        Assert.InRange(stats.BytesConsumed, 250, 1_450);
    }

    [Fact]
    public void GenerateFresh_retries_only_deterministic_exhaustion_and_gives_up_after_exactly_four_seeds()
    {
        var requested = 0;
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV3.GenerateFresh(
            () =>
            {
                requested++;
                return new byte[32];
            },
            _ => new HmacSha256ByteStream(new byte[32], HmacSha256ByteStream.LabelV3, maxBlocks: 1)));

        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
        Assert.Equal(4, requested);

        requested = 0;
        var profile = CipherProfileGeneratorV3.GenerateFresh(
            () => Enumerable.Repeat((byte)(++requested), 32).ToArray(),
            seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV3, requested < 3 ? 1 : 65_536));
        Assert.Equal(3, requested);
        Assert.Equal(3, profile.GeneratorVersion);
        Assert.Throws<InvalidOperationException>(() => CipherProfileGeneratorV3.GenerateFresh(() => new byte[32], _ => throw new InvalidOperationException()));
    }

    [Fact]
    public void GenerateFresh_public_overload_returns_a_valid_regenerable_version_3_profile()
    {
        var a = CipherProfileGeneratorV3.GenerateFresh();
        var b = CipherProfileGeneratorV3.GenerateFresh();
        Assert.Equal(3, a.GeneratorVersion);
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(a));
        Assert.NotEqual(a.Seed.ToArray(), b.Seed.ToArray());
    }

    [Fact]
    public void Provenance_is_explicit_a_version_3_label_is_not_proof_and_decoding_never_regenerates()
    {
        var generated = CipherProfileGeneratorV3.Generate(Seed);
        Assert.True(CipherProfileGeneratorV3.MatchesGeneratedProfile(generated));

        // A structurally valid profile labelled version 3 whose mixing matrix is NOT a Cauchy matrix (AES MixColumns is MDS but not of the generated form) decodes and validates.
        var rounds = generated.Rounds.Select(r => new RoundDefinition(r.Transformations.Select(t =>
            t.Type == TransformationType.MixColumnsGf256 ? new TransformationDescriptor(t.Type, M05Reference.AesMixColumns) : t).ToArray())).ToArray();
        var forged = new CipherProfile(3, Seed, rounds);
        Assert.True(new ProfileValidator().Validate(forged).IsValid);
        Assert.Equal(forged, Serializer.Deserialize(Serializer.Serialize(forged)));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(forged));

        // A weak (identity-like) matrix is also decodable under a V3 label: the label proves nothing about quality.
        var weakRounds = generated.Rounds.Select(r => new RoundDefinition(r.Transformations.Select(t =>
            t.Type == TransformationType.MixColumnsGf256 ? new TransformationDescriptor(t.Type, [1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]) : t).ToArray())).ToArray();
        var weak = new CipherProfile(3, Seed, weakRounds);
        Assert.True(new ProfileValidator().Validate(weak).IsValid);
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(weak));

        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(TestProfiles.Golden1()));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(TestProfiles.SeededGolden()));
        Assert.False(CipherProfileGeneratorV3.MatchesGeneratedProfile(CipherProfileGeneratorV2.Generate(Seed)));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV3.MatchesGeneratedProfile(null!));
    }

    [Fact]
    public void Generated_V3_profiles_are_immutable_snapshots_with_defensive_copies()
    {
        var profile = CipherProfileGeneratorV3.Generate(Seed);
        var seedCopy = profile.Seed.ToArray();
        seedCopy[0] ^= 1;
        Assert.Equal(Seed, profile.Seed.ToArray());
        var parameters = profile.Rounds[0].Transformations[3].Parameters.ToArray();
        parameters[0] ^= 1;
        Assert.Equal(profile, CipherProfileGeneratorV3.Generate(Seed));
    }

    [Fact]
    public void Generated_V3_profiles_integrate_with_the_pipeline_and_satisfy_the_harness()
    {
        var seed = SHA256.HashData([0x4D, 0x33]);
        var profile = CipherProfileGeneratorV3.Generate(seed);
        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        Harness.ReversibilityHarness.AssertContract(pipeline, seed: 778, randomSamples: 1_000);
    }

    [Fact]
    public void Forty_seeds_always_give_MDS_matrices_AES_metrics_and_distinct_profiles()
    {
        var fingerprints = new HashSet<string>();
        var matrices = new HashSet<string>();
        for (var i = 0; i < 40; i++)
        {
            var profile = CipherProfileGeneratorV3.Generate(SHA256.HashData([(byte)i, 0x78]));
            fingerprints.Add(Serializer.ComputeFingerprint(profile));
            foreach (var round in profile.Rounds)
            {
                var matrix = round.Transformations.Single(t => t.Type == TransformationType.MixColumnsGf256).Parameters.ToArray();
                Assert.True(DiffusionAnalyzer.IsMds(matrix));
                matrices.Add(Convert.ToHexString(matrix));
                Assert.Equal(4, SBoxAnalyzer.DifferentialUniformity(round.Transformations[1].Parameters.AsSpan()));
            }
        }

        Assert.Equal(40, fingerprints.Count);
        Assert.True(matrices.Count >= 310, $"Only {matrices.Count} distinct matrices of 320.");
    }
}
