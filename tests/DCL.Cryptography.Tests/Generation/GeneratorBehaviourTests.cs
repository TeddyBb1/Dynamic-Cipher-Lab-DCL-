using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Harness;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;
using static DCL.Cryptography.Tests.Generation.Scripts;

namespace DCL.Cryptography.Tests.Generation;

public sealed class GeneratorBehaviourTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());
    private static readonly byte[] Seed = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Invalid_seed_lengths_are_rejected(int length) =>
        Assert.Throws<ArgumentException>(() => CipherProfileGenerator.Generate(new byte[length]));

    [Fact]
    public void The_seed_is_snapshotted_and_the_profile_owns_its_copy()
    {
        var seed = (byte[])Seed.Clone();
        var profile = CipherProfileGenerator.Generate(seed);
        var again = CipherProfileGenerator.Generate(Seed);
        Array.Clear(seed);
        Assert.Equal(Seed, profile.Seed.ToArray());
        Assert.Equal(again, profile);
    }

    [Fact]
    public void Generation_is_deterministic_for_repeated_and_concurrent_calls()
    {
        var expected = Serializer.Serialize(CipherProfileGenerator.Generate(Seed));
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(expected, Serializer.Serialize(CipherProfileGenerator.Generate(Seed)));
        }

        var results = new byte[32][];
        Parallel.For(0, results.Length, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i => results[i] = Serializer.Serialize(CipherProfileGenerator.Generate(Seed)));
        Assert.All(results, r => Assert.Equal(expected, r));
    }

    [Fact]
    public void Different_seeds_give_different_canonical_encodings_here_but_that_is_not_a_general_guarantee()
    {
        var a = Serializer.Serialize(CipherProfileGenerator.Generate(new byte[32]));
        var b = Serializer.Serialize(CipherProfileGenerator.Generate(Seed));
        Assert.NotEqual(a, b);

        // The seed is part of the encoding, so equal bytes would be required for equal profiles; parameters are compared separately.
        var pa = CipherProfileGenerator.Generate(new byte[32]);
        var pb = CipherProfileGenerator.Generate(Seed);
        Assert.False(pa.Rounds.AsSpan().SequenceEqual(pb.Rounds.AsSpan()));
    }

    [Fact]
    public void A_profile_has_the_exact_v1_shape()
    {
        var profile = CipherProfileGenerator.Generate(Seed);
        Assert.True(Serializer.Deserialize(Serializer.Serialize(profile)).Equals(profile));
        foreach (var round in profile.Rounds)
        {
            Assert.Equal(5, round.Transformations.Length);
            Assert.Equal(TransformationType.XorRoundKey, round.Transformations[0].Type);
            Assert.Equal(TransformationType.SubstituteBytes, round.Transformations[1].Type);
            Assert.Equal(
                new[] { TransformationType.PermuteBytes, TransformationType.RotateWords32, TransformationType.MixColumnsGf256 }.Order(),
                round.Transformations.Skip(2).Select(t => t.Type).Order());
        }

        Assert.True(new ProfileValidator().Validate(profile).IsValid);
    }

    [Fact]
    public void Forced_rejections_are_counted_and_the_stream_is_consumed_in_the_documented_order()
    {
        // One round script: identity substitution (rejected), fixed substitution, identity permutation (rejected), fixed permutation,
        // zero rotation (rejected), rotation 1,2,3,4, singular matrix (rejected), identity matrix (rejected), valid matrix, order draws.
        var round = Concat(
            IdentityShuffle(256), ZeroShuffle(256),
            IdentityShuffle(16), ZeroShuffle(16),
            [0, 0, 0, 0], [1, 2, 3, 4],
            new byte[16], [1, 2, 3, 4, 2, 4, 6, 8, 0, 0, 1, 0, 0, 0, 0, 1], [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1], InvertibleMatrix,
            [0, 0]); // order: Sample(3) = 0, Sample(2) = 0 -> shuffle of [2,3,4] with j = 0 each -> [3,4,2]
        var script = Concat(Enumerable.Repeat(round, 8).ToArray());
        var source = new ListSource(script);

        var profile = CipherProfileGenerator.Generate((byte[])Seed.Clone(), source, out var statistics);

        Assert.Equal(script.Length, source.Consumed);
        Assert.Equal(8, statistics.SubstitutionRejections);
        Assert.Equal(8, statistics.PermutationRejections);
        Assert.Equal(8, statistics.RotationRejections);
        Assert.Equal(24, statistics.MatrixRejections); // all-zero, rank-deficient non-zero, identity: three per round
        foreach (var r in profile.Rounds)
        {
            Assert.Equal(ExpectedZeroShuffle(256), r.Transformations[1].Parameters.ToArray());
            Assert.Equal(
                [TransformationType.RotateWords32, TransformationType.MixColumnsGf256, TransformationType.PermuteBytes],
                r.Transformations.Skip(2).Select(t => t.Type).ToArray());
            Assert.Equal(ExpectedZeroShuffle(16), r.Transformations[4].Parameters.ToArray());
            Assert.Equal(new byte[] { 1, 2, 3, 4 }, r.Transformations[2].Parameters.ToArray());
            Assert.Equal(InvertibleMatrix, r.Transformations[3].Parameters.ToArray());
        }
    }

    [Theory]
    [InlineData("substitution")]
    [InlineData("permutation")]
    [InlineData("rotation")]
    [InlineData("singular matrix")]
    [InlineData("identity matrix")]
    public void The_candidate_cap_of_128_fails_explicitly_after_exactly_128_candidates(string kind)
    {
        // Each candidate is rejected; earlier steps are fed valid candidates so the stream position is known.
        var validSub = ZeroShuffle(256);
        var validPerm = ZeroShuffle(16);
        var validRot = new byte[] { 1, 2, 3, 4 };
        (byte[] prefix, byte[] bad, int size) = kind switch
        {
            "substitution" => (Array.Empty<byte>(), IdentityShuffle(256), 255),
            "permutation" => (validSub, IdentityShuffle(16), 15),
            "rotation" => (Concat(validSub, validPerm), new byte[] { 0, 0, 0, 0 }, 4),
            "singular matrix" => (Concat(validSub, validPerm, validRot), new byte[16], 16),
            _ => (Concat(validSub, validPerm, validRot), [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1], 16),
        };

        var source = new ListSource(Concat(prefix, Concat(Enumerable.Repeat(bad, 128).ToArray()), new byte[1_000]));
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGenerator.Generate((byte[])Seed.Clone(), source, out _));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, e.Failure);
        Assert.Equal(prefix.Length + (128 * size), source.Consumed);
        Assert.DoesNotContain("0102", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_rotation_vector_with_some_zero_amounts_is_accepted_only_all_zero_is_rejected()
    {
        var round = Concat(ZeroShuffle(256), ZeroShuffle(16), [0, 5, 0, 0], InvertibleMatrix, [0, 0]);
        var source = new ListSource(Concat(Enumerable.Repeat(round, 8).ToArray()));
        var profile = CipherProfileGenerator.Generate((byte[])Seed.Clone(), source, out var statistics);
        Assert.Equal(0, statistics.RotationRejections);
        Assert.All(profile.Rounds, r => Assert.Equal(new byte[] { 0, 5, 0, 0 }, r.Transformations[2].Parameters.ToArray()));
    }

    [Fact]
    public void Candidate_127_rejections_then_success_is_accepted()
    {
        var bad = IdentityShuffle(256);
        var round = Concat(Concat(Enumerable.Repeat(bad, 127).ToArray()), ZeroShuffle(256), ZeroShuffle(16), [1, 2, 3, 4], InvertibleMatrix, [0, 0]);
        var source = new ListSource(Concat(Enumerable.Repeat(round, 8).ToArray()));
        CipherProfileGenerator.Generate((byte[])Seed.Clone(), source, out var statistics);
        Assert.Equal(8 * 127, statistics.SubstitutionRejections);
    }

    [Fact]
    public void A_stream_with_too_few_blocks_fails_with_an_explicit_reason()
    {
        var stream = new HmacSha256ByteStream((byte[])Seed.Clone(), maxBlocks: 3);
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGenerator.Generate((byte[])Seed.Clone(), stream, out _));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
    }

    [Fact]
    public void Real_generation_consumes_far_fewer_than_the_65536_block_budget()
    {
        var stream = new HmacSha256ByteStream((byte[])Seed.Clone());
        CipherProfileGenerator.Generate((byte[])Seed.Clone(), stream, out var statistics);
        Assert.InRange(statistics.BlocksProduced, 1, 200);
    }

    [Fact]
    public void GenerateFresh_returns_a_valid_profile_with_its_actual_seed_and_it_regenerates_identically()
    {
        var a = CipherProfileGenerator.GenerateFresh();
        var b = CipherProfileGenerator.GenerateFresh();
        Assert.Equal(1, a.GeneratorVersion);
        Assert.Equal(32, a.Seed.Length);
        Assert.True(new ProfileValidator().Validate(a).IsValid);
        Assert.Equal(a, CipherProfileGenerator.Generate(a.Seed.AsSpan()));
        Assert.NotEqual(a.Seed.ToArray(), b.Seed.ToArray());
        Assert.True(CipherProfileGenerator.MatchesGeneratedProfile(a));
    }

    [Fact]
    public void Provenance_comparison_is_explicit_and_decoding_does_not_depend_on_it()
    {
        var generated = CipherProfileGenerator.Generate(Seed);
        Assert.True(CipherProfileGenerator.MatchesGeneratedProfile(generated));

        // A valid explicit profile labelled version 1 that the generator did not produce decodes fine but does not match.
        var handMade = TestProfiles.SeededGolden();
        Assert.Equal(handMade, Serializer.Deserialize(Serializer.Serialize(handMade)));
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(handMade));

        // Manual profiles are never "generated", and a tampered parameter breaks the match.
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(TestProfiles.Golden1()));
        var tampered = new CipherProfile(1, Seed, generated.Rounds.Select((r, i) => i == 0 ? Replace(r) : r).ToArray());
        Assert.True(new ProfileValidator().Validate(tampered).IsValid);
        Assert.False(CipherProfileGenerator.MatchesGeneratedProfile(tampered));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGenerator.MatchesGeneratedProfile(null!));
    }

    private static RoundDefinition Replace(RoundDefinition round)
    {
        var items = round.Transformations.ToArray();
        var rotation = items.Select((t, i) => (t, i)).First(x => x.t.Type == TransformationType.RotateWords32);
        var amounts = rotation.t.Parameters.ToArray();
        amounts[0] = (byte)((amounts[0] + 1) % 32);
        if (amounts.All(a => a == 0))
        {
            amounts[1] = 1;
        }

        items[rotation.i] = new TransformationDescriptor(TransformationType.RotateWords32, amounts);
        return new RoundDefinition(items);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Generated_profiles_integrate_with_the_pipeline_and_satisfy_the_harness(int index)
    {
        var seed = System.Security.Cryptography.SHA256.HashData([(byte)index, 0x4D]);
        var profile = CipherProfileGenerator.Generate(seed);
        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Enumerable.Range(0, 128).Select(i => (byte)(i + index)).ToArray());
        ReversibilityHarness.AssertContract(pipeline, seed: 300 + index, randomSamples: 1_000);
    }

    [Fact]
    public void Generate_is_stateless_a_failure_leaves_later_calls_unaffected()
    {
        Assert.Throws<ArgumentException>(() => CipherProfileGenerator.Generate(new byte[5]));
        var first = CipherProfileGenerator.Generate(Seed);
        var failure = Assert.Throws<ProfileGenerationException>(() => CipherProfileGenerator.Generate((byte[])Seed.Clone(), new CyclicSource(IdentityShuffle(256)), out _));
        Assert.Equal(ProfileGenerationFailure.CandidateCapExceeded, failure.Failure);
        Assert.Equal(first, CipherProfileGenerator.Generate(Seed));
    }

    [Fact]
    public void The_seed_is_never_used_as_a_key_for_the_transformations()
    {
        // Subkeys are supplied separately; the profile and seed alone fix no subkey: the same profile with different subkeys gives different output.
        var profile = CipherProfileGenerator.Generate(Seed);
        using var a = ExperimentalTransformationPipeline.Create(profile, new byte[128]);
        using var b = ExperimentalTransformationPipeline.Create(profile, Enumerable.Repeat((byte)1, 128).ToArray());
        var s1 = new byte[16];
        var s2 = new byte[16];
        a.Forward(s1);
        b.Forward(s2);
        Assert.NotEqual(s1, s2);
    }

    [Fact]
    public void GenerateFresh_retries_only_deterministic_exhaustion_and_gives_up_after_exactly_four_seeds()
    {
        var requested = 0;
        var e = Assert.Throws<ProfileGenerationException>(() => CipherProfileGenerator.GenerateFresh(
            () =>
            {
                requested++;
                return new byte[32];
            },
            _ => new HmacSha256ByteStream(new byte[32], maxBlocks: 1)));
        Assert.Equal(ProfileGenerationFailure.ByteStreamExhausted, e.Failure);
        Assert.Equal(CipherProfileGenerator.MaxFreshSeedAttempts, requested);
        Assert.Equal(4, requested);
    }

    [Fact]
    public void GenerateFresh_succeeds_on_a_later_seed_and_does_not_swallow_other_exceptions()
    {
        var requested = 0;
        var profile = CipherProfileGenerator.GenerateFresh(
            () => Enumerable.Repeat((byte)(++requested), 32).ToArray(),
            seed => new HmacSha256ByteStream(seed, maxBlocks: requested < 3 ? 1 : 65_536));
        Assert.Equal(3, requested);
        Assert.Equal(Enumerable.Repeat((byte)3, 32), profile.Seed.ToArray());

        Assert.Throws<InvalidOperationException>(() => CipherProfileGenerator.GenerateFresh(
            () => new byte[32],
            _ => throw new InvalidOperationException()));
    }
}
