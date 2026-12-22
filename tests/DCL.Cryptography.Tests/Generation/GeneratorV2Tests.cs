using System.Security.Cryptography;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Analysis;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;
using static DCL.Cryptography.Tests.Generation.Scripts;

namespace DCL.Cryptography.Tests.Generation;

public sealed class GeneratorV2Tests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Seed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] IdentityRows = [1, 2, 4, 8, 16, 32, 64, 128];
    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private const string InitialState = "000102030405060708090a0b0c0d0e0f";

    // Independent external vectors (generated outside this implementation from the written V2 specification). Do not edit to make a test pass.
    public static IEnumerable<object[]> Vectors()
    {
        yield return
        [
            "A", Convert.ToHexString(new byte[32]),
            "991cc88e26563ec6e41844e2bf97fd283bc889e161430f4672eafff2685cea0d",
            "b1e93010bbecbfefd87ce8e512829361bdfef275388a44e52afce9f86584c819",
            new[] { "51243", "51423", "51423", "51243", "51234", "51432", "51234", "51432" },
            "32f8d79a7f96fcf6ee0364a7b459f3a0",
        ];
        yield return
        [
            "B", Convert.ToHexString(Seed),
            "587e36b145d811395be2e0d489df68b86e5cd2fcb735dff699b3ab8da712cf72",
            "b681a5edcf0a34cdc107d114e0c7970b71e297acd99a82ceacaff80518457ac2",
            new[] { "51243", "51324", "51342", "51432", "51324", "51243", "51423", "51423" },
            "b5958159a199d922734a41723a63a511",
        ];
        yield return
        [
            "C", Convert.ToHexString(Enumerable.Repeat((byte)0xFF, 32).ToArray()),
            "2c5e9c9fcbf297f69ef11cd81c3a2d98a01defac3c806f6c05a8fdcd51c571a3",
            "ada3845366bd8c68f9ff3ed4e0b809d2c8b05b73986d8a8f37314fe5b4b7a5ab",
            new[] { "51324", "51324", "51432", "51432", "51243", "51342", "51342", "51342" },
            "246db6be27c9fdd8cc09cd08c61abef2",
        ];
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void External_reference_vector(string name, string seedHex, string firstBlock, string sha256, string[] order, string finalState)
    {
        Assert.NotEmpty(name);
        var seed = Convert.FromHexString(seedHex);

        var block = new byte[32];
        HmacSha256ByteStream.ComputeBlock(seed, HmacSha256ByteStream.LabelV2, 0, block);
        Assert.Equal(firstBlock, Convert.ToHexString(block).ToLowerInvariant());

        var profile = CipherProfileGeneratorV2.Generate(seed);
        Assert.Equal(2, profile.GeneratorVersion);
        Assert.Equal(seed, profile.Seed.ToArray());
        Assert.Equal(8, profile.Rounds.Length);
        Assert.Equal(40, profile.TransformationCount);
        Assert.All(profile.Rounds, r => Assert.Equal(TransformationType.XorRoundKey, r.Transformations[0].Type));
        Assert.Equal(8, profile.Rounds.Count(r => r.Transformations[0].Type == TransformationType.XorRoundKey));

        var encoded = Serializer.Serialize(profile);
        Assert.Equal(2505, encoded.Length);
        Assert.Equal(sha256, Convert.ToHexString(SHA256.HashData(encoded)).ToLowerInvariant());
        Assert.Equal(sha256, Serializer.ComputeFingerprint(profile));
        Assert.Equal(order, profile.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))).ToArray());

        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        var state = Convert.FromHexString(InitialState);
        pipeline.Forward(state);
        Assert.Equal(finalState, Convert.ToHexString(state).ToLowerInvariant());
        pipeline.Inverse(state);
        Assert.Equal(InitialState, Convert.ToHexString(state).ToLowerInvariant());

        Assert.Equal(profile, Serializer.Deserialize(encoded));
        Assert.True(CipherProfileGeneratorV2.MatchesGeneratedProfile(profile));
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(profile)); // V1 refuses a version 2 label
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Every_generated_substitution_table_is_affine_equivalent_to_AES_in_its_metrics_and_inverse_execution_recovers_each_state(string name, string seedHex, string firstBlock, string sha256, string[] order, string finalState)
    {
        Assert.False(string.IsNullOrEmpty(name + firstBlock + sha256 + finalState));
        Assert.Equal(8, order.Length);
        var profile = CipherProfileGeneratorV2.Generate(Convert.FromHexString(seedHex));

        foreach (var table in profile.Rounds.Select(r => r.Transformations[1]))
        {
            Assert.Equal(TransformationType.SubstituteBytes, table.Type);
            var m = SBoxAnalyzer.Analyze(table.Parameters.AsSpan());
            Assert.True(m.Bijective);
            Assert.Equal(4, m.DifferentialUniformity);
            Assert.Equal(112, m.Nonlinearity);
            Assert.Equal(7, m.AlgebraicDegree);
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
    public void The_V2_stream_label_is_distinct_and_the_V1_stream_is_unchanged()
    {
        Assert.Equal("DCL-128/v2/profile"u8.ToArray(), HmacSha256ByteStream.LabelV2.ToArray());
        Assert.Equal("DCL-128/v1/profile"u8.ToArray(), HmacSha256ByteStream.Label.ToArray());
        var v1 = new byte[32];
        var v2 = new byte[32];
        HmacSha256ByteStream.ComputeBlock(new byte[32], 0, v1);
        HmacSha256ByteStream.ComputeBlock(new byte[32], HmacSha256ByteStream.LabelV2, 0, v2);
        Assert.Equal("ee3f5bdd84d1227f26ad178657329781a5b5b36132c9dbf47fe8db21424bc315", Convert.ToHexString(v1).ToLowerInvariant());
        Assert.NotEqual(v1, v2);

        // The instance stream uses the label it was built with.
        var stream = new HmacSha256ByteStream(new byte[32], HmacSha256ByteStream.LabelV2);
        Assert.Equal(v2, Enumerable.Range(0, 32).Select(_ => stream.Next()).ToArray());
    }

    [Fact]
    public void Generation_is_deterministic_for_repeated_and_concurrent_calls_and_separated_from_V1()
    {
        var first = CipherProfileGeneratorV2.Generate(Seed);
        var results = new CipherProfile[16];
        Parallel.For(0, results.Length, i => results[i] = CipherProfileGeneratorV2.Generate(Seed));
        Assert.All(results, r => Assert.Equal(first, r));

        var v1 = CipherProfileGenerator.Generate(Seed);
        Assert.NotEqual(v1, first);
        Assert.NotEqual(Serializer.ComputeFingerprint(v1), Serializer.ComputeFingerprint(first));
        Assert.Equal(1, v1.GeneratorVersion);
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(v1));
        Assert.Equal(CipherProfileGenerator.Generate(Seed), CipherProfileGenerator.Generate(Seed)); // V1 untouched
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Invalid_seed_lengths_are_rejected(int length) =>
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV2.Generate(new byte[length]));

    [Fact]
    public void The_seed_is_snapshotted_and_a_failure_leaves_later_calls_unaffected()
    {
        var seed = (byte[])Seed.Clone();
        var profile = CipherProfileGeneratorV2.Generate(seed);
        seed[0] ^= 0xFF;
        Assert.Equal(Seed, profile.Seed.ToArray());

        var failure = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), new CyclicSource([0]), out _));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, failure.Failure);
        Assert.Equal(profile, CipherProfileGeneratorV2.Generate(Seed));
    }

    private static byte[] RoundScript(byte[] a, byte[] b, byte u, byte v)
    {
        return Concat(
            a, b, [u, v],
            ZeroShuffle(16),
            [1, 2, 3, 4],
            InvertibleMatrix,
            [0, 0]);
    }

    [Fact]
    public void Identity_matrices_are_accepted_and_bytes_are_consumed_in_the_documented_order()
    {
        // A, B, u, v, then the V1 draws for permutation, rotation, matrix and order. u = 0x5A and v = 0xC3 are distinguishable.
        var rowsA = new byte[] { 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F, 0xFF };
        var script = Concat(Enumerable.Range(0, 8).Select(i => i == 0 ? RoundScript(IdentityRows, rowsA, 0x5A, 0xC3) : RoundScript(IdentityRows, IdentityRows, 0, 0)).ToArray());
        var source = new ListSource(script);

        var profile = CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), source, out var statistics);

        Assert.Equal(script.Length, source.Consumed);
        Assert.Equal(new GenerationStatisticsV2(0, 0, 0, 0, 0, 0, script.Length), statistics);
        var round0 = profile.Rounds[0];
        Assert.Equal(NaiveSBoxReference.Affine(IdentityRows, 0x5A, rowsA, 0xC3), round0.Transformations[1].Parameters.ToArray()); // A = identity, B = rowsA
        Assert.Equal(AesSBox.Table.ToArray(), profile.Rounds[1].Transformations[1].Parameters.ToArray());
        Assert.Equal(ExpectedZeroShuffle(16), round0.Transformations[4].Parameters.ToArray());
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, round0.Transformations[2].Parameters.ToArray());
        Assert.Equal(InvertibleMatrix, round0.Transformations[3].Parameters.ToArray());
        Assert.Equal(
            [TransformationType.RotateWords32, TransformationType.MixColumnsGf256, TransformationType.PermuteBytes],
            round0.Transformations.Skip(2).Select(t => t.Type).ToArray());
    }

    [Fact]
    public void Rejected_binary_matrix_candidates_are_counted_per_matrix_and_consume_eight_bytes_each()
    {
        var singular = new byte[] { 1, 2, 4, 8, 16, 32, 64, 64 };
        var round = Concat(
            new byte[8], singular, IdentityRows,   // matrix A: two rejections, then identity
            singular, IdentityRows,                // matrix B: one rejection, then identity
            [0, 0],                                // u, v
            ZeroShuffle(16), [1, 2, 3, 4], InvertibleMatrix, [0, 0]);
        var script = Concat(Enumerable.Repeat(round, 8).ToArray());
        var source = new ListSource(script);

        CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), source, out var statistics);

        Assert.Equal(script.Length, source.Consumed);
        Assert.Equal(16, statistics.MatrixARejections);
        Assert.Equal(8, statistics.MatrixBRejections);
    }

    [Theory]
    [InlineData("A")]
    [InlineData("B")]
    public void The_candidate_cap_of_128_matrices_fails_explicitly_after_exactly_128_candidates(string which)
    {
        var singular = new byte[8]; // rank 0
        var prefix = which == "A" ? [] : IdentityRows;
        var source = new ListSource(Concat(prefix, Concat(Enumerable.Repeat(singular, 128).ToArray()), new byte[1_000]));

        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), source, out _));

        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, e.Failure);
        Assert.Equal(prefix.Length + (128 * 8), source.Consumed);
        Assert.Equal(128, CipherProfileGeneratorV2.MaxCandidateAttempts);
    }

    [Fact]
    public void Candidate_127_rejections_then_an_invertible_matrix_is_accepted()
    {
        var singular = new byte[] { 3, 3, 3, 3, 3, 3, 3, 3 };
        var firstRound = Concat(Concat(Enumerable.Repeat(singular, 127).ToArray()), IdentityRows, IdentityRows, [0, 0], ZeroShuffle(16), [1, 2, 3, 4], InvertibleMatrix, [0, 0]);
        var script = Concat(firstRound, Concat(Enumerable.Repeat(RoundScript(IdentityRows, IdentityRows, 0, 0), 7).ToArray()));

        CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), new ListSource(script), out var statistics);

        Assert.Equal(127, statistics.MatrixARejections);
    }

    [Fact]
    public void A_stream_with_too_few_blocks_fails_with_an_explicit_reason()
    {
        var e = Assert.Throws<ProfileGenerationException>(() =>
            CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), new HmacSha256ByteStream(Seed, HmacSha256ByteStream.LabelV2, maxBlocks: 2), out _));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
    }

    [Fact]
    public void Real_generation_consumes_far_fewer_than_the_65536_block_budget()
    {
        CipherProfileGeneratorV2.Generate((byte[])Seed.Clone(), new HmacSha256ByteStream(Seed, HmacSha256ByteStream.LabelV2), out var statistics);
        Assert.InRange(statistics.BlocksProduced, 20, 200);
    }

    [Fact]
    public void GenerateFresh_retries_only_deterministic_exhaustion_and_gives_up_after_exactly_four_seeds()
    {
        var requested = 0;
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGeneratorV2.GenerateFresh(
            () =>
            {
                requested++;
                return new byte[32];
            },
            _ => new HmacSha256ByteStream(new byte[32], HmacSha256ByteStream.LabelV2, maxBlocks: 1)));

        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
        Assert.Equal(CipherProfileGeneratorV2.MaxFreshSeedAttempts, requested);
        Assert.Equal(4, requested);
    }

    [Fact]
    public void GenerateFresh_succeeds_on_a_later_seed_and_does_not_swallow_other_exceptions()
    {
        var requested = 0;
        var profile = CipherProfileGeneratorV2.GenerateFresh(
            () => Enumerable.Repeat((byte)(++requested), 32).ToArray(),
            seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV2, requested < 3 ? 1 : 65_536));

        Assert.Equal(3, requested);
        Assert.Equal(2, profile.GeneratorVersion);
        Assert.True(CipherProfileGeneratorV2.MatchesGeneratedProfile(profile));
        Assert.Throws<InvalidOperationException>(() => CipherProfileGeneratorV2.GenerateFresh(() => new byte[32], _ => throw new InvalidOperationException()));
    }

    [Fact]
    public void GenerateFresh_public_overload_returns_a_valid_regenerable_version_2_profile()
    {
        var a = CipherProfileGeneratorV2.GenerateFresh();
        var b = CipherProfileGeneratorV2.GenerateFresh();

        Assert.Equal(2, a.GeneratorVersion);
        Assert.True(CipherProfileGeneratorV2.MatchesGeneratedProfile(a));
        Assert.NotEqual(a.Seed.ToArray(), b.Seed.ToArray());
    }

    [Fact]
    public void Provenance_is_explicit_a_version_2_label_is_not_proof_and_decoding_never_regenerates()
    {
        var generated = CipherProfileGeneratorV2.Generate(Seed);
        Assert.True(CipherProfileGeneratorV2.MatchesGeneratedProfile(generated));

        // A structurally valid profile labelled version 2 whose S-boxes are NOT affine-equivalent to AES decodes and validates, but does not match.
        var rounds = generated.Rounds.Select(r => new RoundDefinition(r.Transformations.Select(t =>
            t.Type == TransformationType.SubstituteBytes ? new TransformationDescriptor(t.Type, ExpectedZeroShuffle(256)) : t).ToArray())).ToArray();
        var weak = new CipherProfile(2, Seed, rounds);
        Assert.True(new ProfileValidator().Validate(weak).IsValid);
        Assert.Equal(weak, Serializer.Deserialize(Serializer.Serialize(weak)));
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(weak));
        Assert.True(SBoxAnalyzer.DifferentialUniformity(weak.Rounds[0].Transformations[1].Parameters.AsSpan()) > 4);

        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(TestProfiles.Golden1())); // manual
        Assert.False(CipherProfileGeneratorV2.MatchesGeneratedProfile(TestProfiles.SeededGolden())); // version 1 label
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV2.MatchesGeneratedProfile(null!));
    }

    [Fact]
    public void Versions_0_to_4_validate_and_version_5_is_rejected()
    {
        var round = TestProfiles.Round(TestProfiles.Xor());
        var validator = new ProfileValidator();
        Assert.True(validator.Validate(new CipherProfile(0, [], round)).IsValid);
        Assert.True(validator.Validate(new CipherProfile(1, TestProfiles.Seed(), round)).IsValid);
        Assert.True(validator.Validate(new CipherProfile(2, TestProfiles.Seed(), round)).IsValid);
        Assert.True(validator.Validate(new CipherProfile(3, TestProfiles.Seed(), round)).IsValid);
        Assert.True(validator.Validate(new CipherProfile(4, TestProfiles.Seed(), round)).IsValid);
        Assert.False(validator.Validate(new CipherProfile(5, TestProfiles.Seed(), round)).IsValid);
        Assert.False(validator.Validate(new CipherProfile(2, [], round)).IsValid); // version 2 needs a 32-byte seed
    }

    [Fact]
    public void Generated_V2_profiles_integrate_with_the_pipeline_and_satisfy_the_harness()
    {
        var seed = SHA256.HashData([0x4D, 0x32]);
        var profile = CipherProfileGeneratorV2.Generate(seed);
        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        Harness.ReversibilityHarness.AssertContract(pipeline, seed: 777, randomSamples: 1_000);
    }

    [Fact]
    public void Twenty_seeds_always_give_tables_with_AES_metrics_and_mostly_distinct_tables()
    {
        var tables = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            var profile = CipherProfileGeneratorV2.Generate(SHA256.HashData([(byte)i, 0x77]));
            foreach (var t in profile.Rounds.Select(r => r.Transformations[1].Parameters.ToArray()))
            {
                Assert.Equal(4, SBoxAnalyzer.DifferentialUniformity(t));
                Assert.Equal(112, SBoxAnalyzer.Nonlinearity(t));
                tables.Add(Convert.ToHexString(t));
            }
        }

        Assert.True(tables.Count >= 150, $"Only {tables.Count} distinct tables out of 160.");
    }
}
