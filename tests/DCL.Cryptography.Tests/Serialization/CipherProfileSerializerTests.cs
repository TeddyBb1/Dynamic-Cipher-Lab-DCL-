using DCL.Cryptography.Domain;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Serialization;

public sealed class CipherProfileSerializerTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());

    [Fact]
    public void Constructor_rejects_null_validator()
    {
        Assert.Throws<ArgumentNullException>(() => new CipherProfileSerializer(null!));
    }

    [Fact]
    public void Serialize_and_fingerprint_reject_null_profiles()
    {
        Assert.Throws<ArgumentNullException>(() => Serializer.Serialize(null!));
        Assert.Throws<ArgumentNullException>(() => Serializer.ComputeFingerprint(null!));
    }

    public static TheoryData<string> RoundTripProfiles() => ["minimal", "full", "seeded", "largest"];

    private static CipherProfile Profile(string name) => name switch
    {
        "minimal" => TestProfiles.MinimalValid(),
        "full" => TestProfiles.FullValid(),
        "seeded" => TestProfiles.SeededGolden(),
        "largest" => TestProfiles.Largest(),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    [Theory]
    [MemberData(nameof(RoundTripProfiles))]
    public void S1_round_trip_preserves_the_profile_and_the_bytes(string name)
    {
        var profile = Profile(name);

        var bytes = Serializer.Serialize(profile);
        var decoded = Serializer.Deserialize(bytes);

        Assert.Equal(profile, decoded);
        Assert.Equal(bytes, Serializer.Serialize(decoded));
    }

    [Fact]
    public void S1_largest_valid_profile_fits_the_limit_and_uses_32_rounds_of_8()
    {
        var profile = TestProfiles.Largest();
        Assert.Equal(32, profile.Rounds.Length);
        Assert.All(profile.Rounds, r => Assert.Equal(8, r.Transformations.Length));

        // The format maximum needs 256 parameter bytes in all 256 transformations, but a valid profile needs one
        // XorRoundKey (0 parameter bytes), so the largest valid profile is exactly 256 bytes below MaxEncodedBytes.
        var length = Serializer.Serialize(profile).Length;
        Assert.Equal(CanonicalProfileFormat.MaxEncodedBytes - ProfileLimits.MaxParameterBytes, length);
        Assert.Equal(66121, length);
    }

    [Fact]
    public void S2_golden_vector_1_matches_the_specification_byte_for_byte()
    {
        var bytes = Serializer.Serialize(TestProfiles.Golden1());

        Assert.Equal(20, bytes.Length);
        Assert.Equal(GoldenVectors.Vector1Hex, Convert.ToHexStringLower(bytes));
        Assert.Equal(GoldenVectors.Vector1Fingerprint, Serializer.ComputeFingerprint(TestProfiles.Golden1()));
    }

    [Fact]
    public void S2_golden_vector_2_is_frozen()
    {
        var profile = TestProfiles.SeededGolden();
        var bytes = Serializer.Serialize(profile);

        Assert.Equal(350, bytes.Length);
        Assert.Equal(GoldenVectors.Vector2Hex, Convert.ToHexStringLower(bytes));
        Assert.Equal(GoldenVectors.Vector2Fingerprint, Serializer.ComputeFingerprint(profile));
    }

    [Fact]
    public void S2_golden_vectors_decode_to_the_expected_profiles()
    {
        Assert.Equal(TestProfiles.Golden1(), Serializer.Deserialize(GoldenVectors.Vector1()));
        Assert.Equal(TestProfiles.SeededGolden(), Serializer.Deserialize(GoldenVectors.Vector2()));
    }

    [Fact]
    public void S3_serialize_of_deserialize_is_the_identity_on_golden_bytes()
    {
        foreach (var bytes in new[] { GoldenVectors.Vector1(), GoldenVectors.Vector2() })
        {
            Assert.Equal(bytes, Serializer.Serialize(Serializer.Deserialize(bytes)));
        }
    }

    [Fact]
    public void S4_fingerprint_is_64_lowercase_hex_chars_and_tracks_content()
    {
        var fingerprint = Serializer.ComputeFingerprint(TestProfiles.FullValid());

        Assert.Matches("^[0-9a-f]{64}$", fingerprint);
        Assert.Equal(fingerprint, Serializer.ComputeFingerprint(TestProfiles.FullValid()));

        var changed = new CipherProfile(
            0,
            [],
            TestProfiles.Round(TestProfiles.Substitute(TestProfiles.AesSbox()), TestProfiles.Permute(TestProfiles.ReversedPermutation()), TestProfiles.Rotate(1, 2, 3, 5)),
            TestProfiles.Round(TestProfiles.Mix(TestProfiles.AesMixColumns), TestProfiles.Xor()));

        Assert.NotEqual(fingerprint, Serializer.ComputeFingerprint(changed));
        Assert.Matches("^[0-9a-f]{64}$", Serializer.ComputeFingerprint(changed));
    }

    [Fact]
    public void S7_serialize_rejects_invalid_profiles()
    {
        var invalid = new CipherProfile(0, [], TestProfiles.Round(TestProfiles.Rotate(1, 2, 3, 4)));

        var exception = Assert.Throws<InvalidProfileException>(() => Serializer.Serialize(invalid));
        Assert.Equal(ProfileValidationErrorCode.MissingKeyMixing, exception.ValidationResult.Errors[0].Code);
        Assert.Throws<InvalidProfileException>(() => Serializer.ComputeFingerprint(invalid));
        Assert.Throws<InvalidProfileException>(() => Serializer.Serialize(new CipherProfile(0, [], [])));
    }

    [Fact]
    public void S10_max_encoded_bytes_is_66377_and_the_worst_case_layout_has_exactly_that_length()
    {
        Assert.Equal(66377, CanonicalProfileFormat.MaxEncodedBytes);
        Assert.Equal(8, CanonicalProfileFormat.FixedHeaderBytes);
        Assert.Equal(1, CanonicalProfileFormat.CurrentVersion);
        Assert.Equal("DCLP"u8.ToArray(), CanonicalProfileFormat.Magic.ToArray());

        var raw = MalformedInputTests.RawWorstCase();
        Assert.Equal(CanonicalProfileFormat.MaxEncodedBytes, raw.Length);

        // Within the cap and structurally fine: rejected only for a semantic reason (no key mixing, identity S-boxes).
        Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(raw));
    }
}
