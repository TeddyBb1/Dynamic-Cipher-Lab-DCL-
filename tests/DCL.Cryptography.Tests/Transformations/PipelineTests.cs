using DCL.Cryptography.Domain;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Harness;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;
using static DCL.Cryptography.Tests.TestProfiles;

namespace DCL.Cryptography.Tests.Transformations;

public sealed class PipelineTests
{
    private static byte[] Keys(int count) =>
        Enumerable.Range(0, count * 16).Select(i => (byte)((i * 29) + (i / 16 * 7) + 3)).ToArray();

    private static byte[] Key(int index) => Keys(index + 1)[(index * 16)..];

    [Fact]
    public void A_single_transformation_profile_acts_like_that_transformation()
    {
        var profile = new CipherProfile(0, [], Round(Xor()));
        using var p = ExperimentalTransformationPipeline.Create(profile, Key(0));
        var s = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        p.Forward(s);
        Assert.Equal(Oracles.Xor(Key(0), Enumerable.Range(0, 16).Select(i => (byte)i).ToArray()), s);
        Assert.Equal(1, p.StepCount);
        Assert.Equal(1, p.SubkeyCount);
    }

    [Fact]
    public void Forward_follows_profile_order_and_matches_the_oracles_for_all_five_types()
    {
        var sbox = Oracles.AesSboxLiteral;
        var perm = Configurations.Cyclic(3);
        var rot = new byte[] { 3, 5, 7, 11 };
        var profile = new CipherProfile(0, [], Round(Substitute(sbox), Xor(), Permute(perm)), Round(Mix(AesMixColumns), Rotate(rot), Xor()));
        var k0 = Key(0);
        var k1 = Key(1);
        using var p = ExperimentalTransformationPipeline.Create(profile, Keys(2));

        var input = Enumerable.Range(0, 16).Select(i => (byte)(i * 13)).ToArray();
        var expected = Oracles.Substitute(sbox, input);
        expected = Oracles.Xor(k0, expected);
        expected = Oracles.Permute(perm, expected);
        expected = Oracles.Mix(AesMixColumns, expected);
        expected = Oracles.Rotate(rot, expected, true);
        expected = Oracles.Xor(k1, expected);

        var actual = (byte[])input.Clone();
        p.Forward(actual);
        Assert.Equal(expected, actual);
        p.Inverse(actual);
        Assert.Equal(input, actual);
    }

    [Fact]
    public void Inverse_runs_in_reverse_order_with_the_matching_subkeys()
    {
        // Non-commuting steps make the round trip depend on reverse ordering; swapping the two subkeys must give a different (wrong) result.
        var profile = new CipherProfile(0, [], Round(Xor(), Substitute(Oracles.AesSboxLiteral), Xor(), Permute(Configurations.Cyclic(1))));
        using var p = ExperimentalTransformationPipeline.Create(profile, Keys(2));
        var input = Enumerable.Range(1, 16).Select(i => (byte)(i * 3)).ToArray();
        var s = (byte[])input.Clone();
        p.Forward(s);
        var encrypted = (byte[])s.Clone();
        p.Inverse(s);
        Assert.Equal(input, s);

        using var swapped = ExperimentalTransformationPipeline.Create(profile, Keys(2).Skip(16).Concat(Keys(2).Take(16)).ToArray());
        var wrong = (byte[])encrypted.Clone();
        swapped.Inverse(wrong);
        Assert.NotEqual(input, wrong);
    }

    [Fact]
    public void Repeated_transformations_multiple_rounds_and_many_keys_round_trip()
    {
        var rounds = new List<RoundDefinition>();
        for (var i = 0; i < 6; i++)
        {
            rounds.Add(Round(Substitute(Oracles.AesSboxLiteral), Xor(), Substitute(Oracles.AesSboxLiteral), Rotate(1, 2, 3, 4), Xor()));
        }

        var profile = new CipherProfile(0, [], rounds.ToArray());
        using var p = ExperimentalTransformationPipeline.Create(profile, Keys(12));
        Assert.Equal(12, p.SubkeyCount);
        Assert.Equal(30, p.StepCount);
        ReversibilityHarness.AssertContract(p, seed: 55, randomSamples: 2_000);
    }

    [Fact]
    public void Smallest_and_largest_valid_profiles_work()
    {
        using var smallest = ExperimentalTransformationPipeline.Create(MinimalValid(), Key(0));
        ReversibilityHarness.AssertReversible(smallest, seed: 1, randomSamples: 1_000);

        using var largest = ExperimentalTransformationPipeline.Create(Largest(), Key(0));
        Assert.Equal(256, largest.StepCount);
        ReversibilityHarness.AssertReversible(largest, seed: 2, randomSamples: 1_000);
    }

    [Fact]
    public void A_profile_with_the_maximum_of_256_subkeys_works()
    {
        var round = Round(Enumerable.Repeat(Xor(), 8).ToArray());
        var profile = new CipherProfile(0, [], Enumerable.Repeat(round, 32).ToArray());
        using var p = ExperimentalTransformationPipeline.Create(profile, Keys(256));
        Assert.Equal(256, p.SubkeyCount);
        var s = new byte[16];
        p.Forward(s);
        var expected = new byte[16];
        for (var k = 0; k < 256; k++)
        {
            expected = Oracles.Xor(Keys(256)[(k * 16)..((k * 16) + 16)], expected);
        }

        Assert.Equal(expected, s);
    }

    [Fact]
    public void Invalid_profiles_are_rejected_before_any_transformation_is_built()
    {
        Assert.Throws<ArgumentNullException>(() => ExperimentalTransformationPipeline.Create(null!, []));

        var noKey = new CipherProfile(0, [], Round(Rotate(1, 2, 3, 4)));
        Assert.Throws<InvalidProfileException>(() => ExperimentalTransformationPipeline.Create(noKey, []));

        var identity = new CipherProfile(0, [], Round(Permute(IdentityPermutation(16)), Xor()));
        Assert.Throws<InvalidProfileException>(() => ExperimentalTransformationPipeline.Create(identity, Key(0)));

        var unknown = new CipherProfile(0, [], Round(new TransformationDescriptor((TransformationType)99, []), Xor()));
        Assert.Throws<InvalidProfileException>(() => ExperimentalTransformationPipeline.Create(unknown, Key(0)));

        var badGenerator = new CipherProfile(7, Seed(), Round(Xor()));
        Assert.Throws<InvalidProfileException>(() => ExperimentalTransformationPipeline.Create(badGenerator, Key(0)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void The_subkey_material_length_must_match_the_number_of_XorRoundKey_descriptors(int length)
    {
        var profile = new CipherProfile(0, [], Round(Xor()));
        Assert.Throws<ArgumentException>(() => ExperimentalTransformationPipeline.Create(profile, new byte[length]));
    }

    [Fact]
    public void Wrong_state_length_is_rejected_without_modifying_the_state()
    {
        using var p = ExperimentalTransformationPipeline.Create(FullValid(), Key(0));
        ReversibilityHarness.AssertNoMutationOnRejectedInput(p, seed: 8);
    }

    [Fact]
    public void Dispose_zeroes_subkeys_and_disables_the_pipeline_before_any_state_is_touched()
    {
        var p = ExperimentalTransformationPipeline.Create(FullValid(), Key(0));
        p.Dispose();
        var s = Enumerable.Repeat((byte)0x11, 16).ToArray();
        Assert.Throws<ObjectDisposedException>(() => p.Forward(s));
        Assert.Throws<ObjectDisposedException>(() => p.Inverse(s));
        Assert.All(s, b => Assert.Equal(0x11, b));
        Assert.Equal("ExperimentalTransformationPipeline(5 steps)", p.ToString());
    }

    [Fact]
    public void A_disposed_pipeline_is_rejected_before_state_is_touched_even_when_the_last_step_is_not_keyed()
    {
        var profile = new CipherProfile(0, [], Round(Xor(), Rotate(1, 2, 3, 4)));
        var p = ExperimentalTransformationPipeline.Create(profile, Key(0));
        p.Dispose();
        var s = Enumerable.Repeat((byte)0x11, 16).ToArray();
        Assert.Throws<ObjectDisposedException>(() => p.Forward(s));
        Assert.Throws<ObjectDisposedException>(() => p.Inverse(s));
        Assert.All(s, b => Assert.Equal(0x11, b));
    }

    [Fact]
    public void The_pipeline_does_not_alter_profile_serialization()
    {
        var serializer = new CipherProfileSerializer(new ProfileValidator());
        var before = serializer.Serialize(SeededGolden());
        using var p = ExperimentalTransformationPipeline.Create(SeededGolden(), Key(0));
        Assert.Equal(before, serializer.Serialize(SeededGolden()));
        Assert.Equal(DCL.Cryptography.Tests.Serialization.GoldenVectors.Vector2Hex, Convert.ToHexString(before).ToLowerInvariant());
    }
}
