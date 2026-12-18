using System.Diagnostics;
using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Tests.Domain;

public sealed class DomainModelTests
{
    [Fact]
    public void D1_constructors_reject_null_elements()
    {
        Assert.Throws<ArgumentException>(() => new RoundDefinition(new TransformationDescriptor?[] { TestProfiles.Xor(), null }!));
        Assert.Throws<ArgumentException>(() => new CipherProfile(0, [], new RoundDefinition?[] { null }!));
    }

    [Fact]
    public void D2_equal_content_is_equal_with_equal_hash_codes()
    {
        var a = TestProfiles.FullValid();
        var b = TestProfiles.FullValid();

        Assert.NotSame(a, b);
        Assert.True(a.Equals(b));
        Assert.True(a == b);
        Assert.False(a != b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.Equal(a.Rounds[0], b.Rounds[0]);
        Assert.Equal(a.Rounds[0].Transformations[0], b.Rounds[0].Transformations[0]);
        Assert.Equal(a.Rounds[0].GetHashCode(), b.Rounds[0].GetHashCode());
        Assert.Equal(a.Rounds[0].Transformations[0].GetHashCode(), b.Rounds[0].Transformations[0].GetHashCode());
        Assert.True(a.Equals((object)b));
    }

    [Fact]
    public void D2_null_comparisons_are_false_and_operators_are_null_safe()
    {
        var a = TestProfiles.MinimalValid();
        Assert.False(a.Equals(null));
        Assert.False(a.Equals((object?)null));
        Assert.False(a == null);
        Assert.True(a != null);
        Assert.True((CipherProfile?)null == null);
        Assert.False(TestProfiles.Xor().Equals((object)"x"));
    }

    [Fact]
    public void D2_one_changed_parameter_byte_makes_descriptors_unequal()
    {
        var table = TestProfiles.IdentityPermutation(16);
        table[0] = 1;
        table[1] = 0;
        var other = (byte[])table.Clone();
        other[2] = 3;
        other[3] = 2;

        Assert.NotEqual(TestProfiles.Permute(table), TestProfiles.Permute(other));
        Assert.True(TestProfiles.Permute(table) != TestProfiles.Permute(other));
    }

    [Fact]
    public void D2_changed_type_makes_descriptors_unequal()
    {
        var a = new TransformationDescriptor(TransformationType.RotateWords32, [1, 2, 3, 4]);
        var b = new TransformationDescriptor(TransformationType.RotateWords32, [1, 2, 3, 5]);
        var c = new TransformationDescriptor(TransformationType.PermuteBytes, [1, 2, 3, 4]);

        Assert.NotEqual(a, b);
        Assert.NotEqual(a, c);
    }

    [Fact]
    public void D2_changed_seed_generator_version_or_round_order_makes_profiles_unequal()
    {
        var r1 = TestProfiles.Round(TestProfiles.Xor());
        var r2 = TestProfiles.Round(TestProfiles.Rotate(1, 2, 3, 4));
        var seed = TestProfiles.Seed();
        var seed2 = TestProfiles.Seed();
        seed2[31] ^= 1;

        var baseline = new CipherProfile(1, seed, r1, r2);

        Assert.Equal(baseline, new CipherProfile(1, TestProfiles.Seed(), r1, r2));
        Assert.NotEqual(baseline, new CipherProfile(1, seed2, r1, r2));
        Assert.NotEqual(baseline, new CipherProfile(2, seed, r1, r2));
        Assert.NotEqual(baseline, new CipherProfile(1, seed, r2, r1));
        Assert.NotEqual(baseline, new CipherProfile(1, seed, r1));
    }

    [Fact]
    public void D3_mutating_the_source_arrays_does_not_change_the_objects()
    {
        var parameters = new byte[] { 1, 2, 3, 4 };
        var descriptor = new TransformationDescriptor(TransformationType.RotateWords32, parameters);
        var descriptorHash = descriptor.GetHashCode();
        parameters[0] = 99;
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, descriptor.Parameters.ToArray());
        Assert.Equal(descriptorHash, descriptor.GetHashCode());

        var items = new[] { TestProfiles.Xor(), descriptor };
        var round = new RoundDefinition(items);
        items[0] = TestProfiles.Rotate(9, 9, 9, 9);
        Assert.Equal(TestProfiles.Xor(), round.Transformations[0]);

        var seed = TestProfiles.Seed();
        var rounds = new[] { round };
        var profile = new CipherProfile(1, seed, rounds);
        seed[0] = 0xEE;
        rounds[0] = TestProfiles.Round(TestProfiles.Xor());
        Assert.Equal(0, profile.Seed[0]);
        Assert.Equal(round, profile.Rounds[0]);
        Assert.Equal(2, profile.TransformationCount);
    }

    [Fact]
    public void Profile_properties_are_computed_from_the_content()
    {
        var profile = TestProfiles.FullValid();
        Assert.Equal(5, profile.TransformationCount);
        Assert.True(profile.IsManual);
        Assert.False(TestProfiles.SeededGolden().IsManual);
        Assert.Equal(2, profile.Rounds.Length);
        Assert.Empty(new TransformationDescriptor(TransformationType.XorRoundKey, []).Parameters);
    }

    [Fact]
    public void D4_to_string_never_contains_seed_or_parameter_bytes()
    {
        var seed = Enumerable.Repeat((byte)0xAB, ProfileLimits.SeedSizeBytes).ToArray();
        var descriptor = new TransformationDescriptor(TransformationType.PermuteBytes, Enumerable.Repeat((byte)0xAB, 16).ToArray());
        var round = new RoundDefinition(descriptor);
        var profile = new CipherProfile(1, seed, round);

        foreach (var text in new[] { descriptor.ToString(), round.ToString(), profile.ToString() })
        {
            Assert.DoesNotContain("AB", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("171", text, StringComparison.Ordinal);
        }

        Assert.Equal("PermuteBytes[16]", descriptor.ToString());
        Assert.Equal("Round[1]", round.ToString());
        Assert.Equal("CipherProfile(gen 1, 1 rounds, 1 transformations)", profile.ToString());
    }

    // ---- Equality is decided by the fields, not by the cached hash code (QA M1).

    [Fact]
    public void D2_descriptors_that_differ_only_by_type_are_unequal()
    {
        var a = new TransformationDescriptor(TransformationType.XorRoundKey, []);
        var b = new TransformationDescriptor((TransformationType)6, []);
        var c = new TransformationDescriptor(TransformationType.SubstituteBytes, [1, 2]);
        var d = new TransformationDescriptor(TransformationType.PermuteBytes, [1, 2]);

        Assert.False(a.Equals(b));
        Assert.False(b.Equals(a));
        Assert.False(c.Equals(d));
        Assert.False(d.Equals(c));
        Assert.True(a != b);
    }

    [Fact]
    public void D2_descriptors_that_differ_only_by_parameters_are_unequal()
    {
        var a = new TransformationDescriptor(TransformationType.RotateWords32, [1, 2, 3, 4]);
        var b = new TransformationDescriptor(TransformationType.RotateWords32, [1, 2, 3, 5]);
        var c = new TransformationDescriptor(TransformationType.RotateWords32, [1, 2, 3]);

        Assert.False(a.Equals(b));
        Assert.False(a.Equals(c));
        Assert.False(c.Equals(a));
    }

    [Fact]
    public void D2_rounds_that_differ_only_by_one_transformation_type_or_order_are_unequal()
    {
        var x = TestProfiles.Xor();
        var r = TestProfiles.Rotate(1, 2, 3, 4);
        var sameParametersOtherType = new TransformationDescriptor(TransformationType.PermuteBytes, [1, 2, 3, 4]);

        Assert.False(new RoundDefinition(x, r).Equals(new RoundDefinition(x, sameParametersOtherType)));
        Assert.False(new RoundDefinition(x, r).Equals(new RoundDefinition(r, x)));
        Assert.False(new RoundDefinition(x, r).Equals(new RoundDefinition(x)));
        Assert.True(new RoundDefinition(x, r).Equals(new RoundDefinition(TestProfiles.Xor(), TestProfiles.Rotate(1, 2, 3, 4))));
    }

    [Fact]
    public void D2_profiles_that_differ_only_by_generator_version_seed_or_rounds_are_unequal()
    {
        var round = TestProfiles.Round(TestProfiles.Xor());
        var otherRound = TestProfiles.Round(TestProfiles.Xor(), TestProfiles.Rotate(1, 2, 3, 4));
        var otherSeed = TestProfiles.Seed();
        otherSeed[0] ^= 1;

        var baseline = new CipherProfile(1, TestProfiles.Seed(), round);

        Assert.False(baseline.Equals(new CipherProfile(2, TestProfiles.Seed(), round)));
        Assert.False(new CipherProfile(0, [], round).Equals(new CipherProfile(1, [], round)));
        Assert.False(baseline.Equals(new CipherProfile(1, otherSeed, round)));
        Assert.False(baseline.Equals(new CipherProfile(1, TestProfiles.Seed(), otherRound)));
        Assert.True(baseline.Equals(new CipherProfile(1, TestProfiles.Seed(), TestProfiles.Round(TestProfiles.Xor()))));
    }

    // ---- The constructors copy the caller's memory first (security L-1, CWE-367).

    private const int RaceMilliseconds = 1_000;
    private const int RaceMaxIterations = 200_000;

    /// <summary>Runs <paramref name="construct"/> repeatedly (bounded by time and count) while a second thread keeps running <paramref name="mutate"/>.</summary>
    private static void Race(Action mutate, Action construct)
    {
        using var stop = new CancellationTokenSource();
        var mutator = new Thread(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                mutate();
            }
        })
        { IsBackground = true };

        mutator.Start();
        try
        {
            var clock = Stopwatch.StartNew();
            for (var i = 0; i < RaceMaxIterations && clock.ElapsedMilliseconds < RaceMilliseconds; i++)
            {
                construct();
            }
        }
        finally
        {
            stop.Cancel();
            Assert.True(mutator.Join(TimeSpan.FromSeconds(10)), "The mutator thread did not stop.");
        }
    }

    [Fact]
    public void D6_round_constructor_never_yields_a_null_element_while_the_source_array_is_mutated()
    {
        var valid = TestProfiles.Xor();
        var source = Enumerable.Repeat(valid, 512).ToArray();

        Race(
            () =>
            {
                for (var i = 0; i < source.Length; i++)
                {
                    source[i] = null!;
                }

                for (var i = 0; i < source.Length; i++)
                {
                    source[i] = valid;
                }
            },
            () =>
            {
                try
                {
                    var round = new RoundDefinition(source);
                    Assert.All(round.Transformations, t => Assert.NotNull(t));
                    Assert.Equal(round.GetHashCode(), new RoundDefinition(round.Transformations.AsSpan()).GetHashCode());
                }
                catch (ArgumentException)
                {
                    // The copy contained a null: the documented rejection.
                }
            });
    }

    [Fact]
    public void D6_profile_constructor_never_yields_a_null_round_while_the_source_array_is_mutated()
    {
        var valid = TestProfiles.Round(TestProfiles.Xor());
        var source = Enumerable.Repeat(valid, 512).ToArray();

        Race(
            () =>
            {
                for (var i = 0; i < source.Length; i++)
                {
                    source[i] = null!;
                }

                for (var i = 0; i < source.Length; i++)
                {
                    source[i] = valid;
                }
            },
            () =>
            {
                try
                {
                    var profile = new CipherProfile(0, [], source);
                    Assert.All(profile.Rounds, r => Assert.NotNull(r));
                    Assert.Equal(profile.Rounds.Length, profile.TransformationCount);
                    Assert.Equal(profile.GetHashCode(), new CipherProfile(0, [], profile.Rounds.AsSpan()).GetHashCode());
                }
                catch (ArgumentException)
                {
                    // The copy contained a null: the documented rejection.
                }
            });
    }

    [Fact]
    public void D6_profile_and_descriptor_hash_codes_describe_the_copy_while_the_source_bytes_are_mutated()
    {
        var seedSource = TestProfiles.Seed();
        var parameterSource = new byte[ProfileLimits.MaxParameterBytes];
        var round = TestProfiles.Round(TestProfiles.Xor());

        Race(
            () =>
            {
                Array.Fill(seedSource, (byte)0xFF);
                Array.Fill(parameterSource, (byte)0xFF);
                Array.Clear(seedSource);
                Array.Clear(parameterSource);
            },
            () =>
            {
                var descriptor = new TransformationDescriptor(TransformationType.SubstituteBytes, parameterSource);
                Assert.Equal(descriptor.GetHashCode(), new TransformationDescriptor(descriptor.Type, descriptor.Parameters.AsSpan()).GetHashCode());

                var profile = new CipherProfile(1, seedSource, round);
                Assert.Equal(profile.GetHashCode(), new CipherProfile(1, profile.Seed.AsSpan(), round).GetHashCode());
            });
    }
}
