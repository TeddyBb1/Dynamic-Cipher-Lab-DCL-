// M07 audit D-10: proves the fail-closed behaviour of the provenance check, which mutation V14 (catch returns true) targets. The failure is injected through the internal seam.
using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

public sealed class M06FailClosedTests
{
    private static readonly byte[] Seed = SHA256.HashData("fail-closed"u8);

    public static TheoryData<ProfileGenerationFailure> AllFailures() => new(Enum.GetValues<ProfileGenerationFailure>());

    [Fact]
    public void Failure_enum_has_the_three_documented_values()
    {
        Assert.Equal(3, Enum.GetValues<ProfileGenerationFailure>().Length);
    }

    /// <summary>Kills V14: a regeneration that throws ProfileGenerationException must give false, never true and never an exception.</summary>
    [Theory]
    [MemberData(nameof(AllFailures))]
    public void Regeneration_failure_fails_closed(ProfileGenerationFailure failure)
    {
        var profile = CipherProfileGeneratorV4.Generate(Seed);
        var calls = 0;
        var result = CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, _ =>
        {
            calls++;
            throw new ProfileGenerationException(failure);
        });
        Assert.False(result);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Other_exception_types_propagate_unchanged()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seed);
        Assert.Throws<InvalidOperationException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, _ => throw new InvalidOperationException()));
        Assert.Throws<ArgumentException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, _ => throw new ArgumentException("x")));
        Assert.Throws<OutOfMemoryException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, _ => throw new OutOfMemoryException()));
    }

    [Fact]
    public void Regeneration_is_not_invoked_for_wrong_version_or_seed_length_and_null_arguments_throw()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seed);
        var v3Label = new CipherProfile(3, Seed, profile.Rounds.ToArray());
        var shortSeed = new CipherProfile(4, new byte[31], profile.Rounds.ToArray());
        Func<byte[], CipherProfile> boom = _ => throw new InvalidOperationException("must not be called");
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(v3Label, boom));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(shortSeed, boom));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(null!, boom));
        Assert.Throws<ArgumentNullException>(() => CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, null!));
    }

    [Fact]
    public void Normal_behaviour_is_unchanged_through_the_seam_and_the_public_method()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seed);
        byte[]? seen = null;
        Assert.True(CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, s =>
        {
            seen = s;
            return CipherProfileGeneratorV4.Generate(s);
        }));
        Assert.Equal(Seed, seen);
        Assert.True(CipherProfileGeneratorV4.MatchesGeneratedProfile(profile));
        var other = CipherProfileGeneratorV4.Generate(SHA256.HashData("other"u8));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(profile, _ => other));
    }

    [Fact]
    public void Version_4_profile_with_32_byte_seed_that_does_not_match_returns_false()
    {
        var other = CipherProfileGeneratorV4.Generate(SHA256.HashData("other"u8));
        var forged = new CipherProfile(4, Seed, other.Rounds.ToArray());
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(forged));
        Assert.False(CipherProfileGeneratorV4.MatchesGeneratedProfile(forged, s => CipherProfileGeneratorV4.Generate(s)));
    }
}
