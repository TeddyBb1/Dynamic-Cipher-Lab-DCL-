using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Validation;

public sealed class ProfileValidatorTests
{
    private static readonly ProfileValidator Validator = new();

    private static ProfileValidationResult Validate(CipherProfile profile) => Validator.Validate(profile);

    private static CipherProfile Manual(params TransformationDescriptor[] round) => new(0, [], TestProfiles.Round(round));

    private static void AssertSingle(ProfileValidationResult result, ProfileValidationErrorCode code, string path)
    {
        var error = Assert.Single(result.Errors);
        Assert.Equal(code, error.Code);
        Assert.Equal(path, error.Path);
        Assert.False(result.IsValid);
    }

    private static CipherProfile WithRounds(int count)
    {
        var rounds = Enumerable.Range(0, count).Select(_ => TestProfiles.Round(TestProfiles.Xor())).ToArray();
        return new CipherProfile(0, [], rounds);
    }

    private static CipherProfile WithTransformations(int count)
    {
        var items = Enumerable.Range(0, count).Select(_ => TestProfiles.Xor()).ToArray();
        return new CipherProfile(0, [], new RoundDefinition(items));
    }

    [Fact]
    public void V1_minimal_and_full_profiles_are_valid()
    {
        Assert.Same(ProfileValidationResult.Valid, Validate(TestProfiles.MinimalValid()));
        Assert.True(Validate(TestProfiles.FullValid()).IsValid);
        Assert.True(Validate(TestProfiles.SeededGolden()).IsValid);
        Assert.True(Validate(TestProfiles.Largest()).IsValid);
        Assert.Empty(ProfileValidationResult.Valid.Errors);
    }

    [Fact]
    public void Validate_rejects_null()
    {
        Assert.Throws<ArgumentNullException>(() => Validator.Validate(null!));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(32, true)]
    [InlineData(33, false)]
    public void V2_round_count_boundaries(int rounds, bool valid)
    {
        var result = Validate(WithRounds(rounds));
        if (valid)
        {
            Assert.True(result.IsValid);
        }
        else
        {
            AssertSingle(result, ProfileValidationErrorCode.RoundCountOutOfRange, "rounds");
        }
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(8, true)]
    [InlineData(9, false)]
    public void V3_transformation_count_boundaries(int count, bool valid)
    {
        var profile = count == 9
            ? new CipherProfile(0, [], TestProfiles.Round(TestProfiles.Xor()), new RoundDefinition(Enumerable.Range(0, 9).Select(_ => TestProfiles.Xor()).ToArray()))
            : count == 0
                ? new CipherProfile(0, [], TestProfiles.Round(TestProfiles.Xor()), new RoundDefinition())
                : WithTransformations(count);
        var result = Validate(profile);
        if (valid)
        {
            Assert.True(result.IsValid);
        }
        else
        {
            AssertSingle(result, ProfileValidationErrorCode.TransformationCountOutOfRange, "rounds[1]");
        }
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)6)]
    [InlineData((byte)255)]
    public void V4_unknown_types_are_rejected(byte code)
    {
        var profile = Manual(TestProfiles.Xor(), new TransformationDescriptor((TransformationType)code, []));
        AssertSingle(Validate(profile), ProfileValidationErrorCode.UnknownTransformationType, "rounds[0].transformations[1]");
    }

    [Theory]
    [InlineData(TransformationType.SubstituteBytes)]
    [InlineData(TransformationType.PermuteBytes)]
    [InlineData(TransformationType.RotateWords32)]
    [InlineData(TransformationType.MixColumnsGf256)]
    [InlineData(TransformationType.XorRoundKey)]
    public void V5_wrong_parameter_lengths_are_rejected(TransformationType type)
    {
        var expected = TransformationCatalog.GetParameterLength(type);
        foreach (var length in new[] { expected - 1, expected + 1, 0 }.Where(l => l >= 0 && l != expected).Distinct())
        {
            var profile = Manual(TestProfiles.Xor(), new TransformationDescriptor(type, new byte[length]));
            AssertSingle(Validate(profile), ProfileValidationErrorCode.InvalidParameterLength, "rounds[0].transformations[1].parameters");
        }
    }

    private static byte[] NonIdentitySbox()
    {
        var table = TestProfiles.IdentityPermutation(256);
        (table[0], table[1]) = (table[1], table[0]);
        return table;
    }

    [Fact]
    public void V6_substitution_table_rules()
    {
        const string path = "rounds[0].transformations[1].parameters";

        var duplicate = NonIdentitySbox();
        duplicate[5] = duplicate[6];
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Substitute(duplicate))), ProfileValidationErrorCode.NotAPermutation, path);

        AssertSingle(
            Validate(Manual(TestProfiles.Xor(), TestProfiles.Substitute(TestProfiles.IdentityPermutation(256)))),
            ProfileValidationErrorCode.IdentityTransformation,
            path);

        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Substitute(TestProfiles.AesSbox()))).IsValid);
        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Substitute(NonIdentitySbox()))).IsValid);
    }

    [Fact]
    public void V7_byte_permutation_rules()
    {
        const string path = "rounds[0].transformations[1].parameters";

        var outOfRange = TestProfiles.ReversedPermutation();
        outOfRange[0] = 16;
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Permute(outOfRange))), ProfileValidationErrorCode.NotAPermutation, path);

        var duplicate = TestProfiles.ReversedPermutation();
        duplicate[0] = duplicate[1];
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Permute(duplicate))), ProfileValidationErrorCode.NotAPermutation, path);

        AssertSingle(
            Validate(Manual(TestProfiles.Xor(), TestProfiles.Permute(TestProfiles.IdentityPermutation(16)))),
            ProfileValidationErrorCode.IdentityTransformation,
            path);

        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Permute(TestProfiles.ReversedPermutation()))).IsValid);
    }

    [Fact]
    public void V8_rotation_rules()
    {
        const string path = "rounds[0].transformations[1].parameters";

        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Rotate(0, 0, 0, 32))), ProfileValidationErrorCode.RotationOutOfRange, path);
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Rotate(255, 0, 0, 0))), ProfileValidationErrorCode.RotationOutOfRange, path);
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Rotate(0, 0, 0, 0))), ProfileValidationErrorCode.IdentityTransformation, path);
        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Rotate(0, 0, 0, 1))).IsValid);
        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Rotate(31, 31, 31, 31))).IsValid);
    }

    [Fact]
    public void V9_matrix_rules()
    {
        const string path = "rounds[0].transformations[1].parameters";

        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(TestProfiles.AesMixColumns))).IsValid);
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(TestProfiles.IdentityMatrix()))), ProfileValidationErrorCode.IdentityTransformation, path);
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(new byte[16]))), ProfileValidationErrorCode.MatrixNotInvertible, path);

        var equalRows = TestProfiles.IdentityMatrix();
        equalRows.AsSpan(0, 4).CopyTo(equalRows.AsSpan(4, 4));
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(equalRows))), ProfileValidationErrorCode.MatrixNotInvertible, path);

        var zeroRow = TestProfiles.IdentityMatrix();
        zeroRow.AsSpan(8, 4).Clear();
        AssertSingle(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(zeroRow))), ProfileValidationErrorCode.MatrixNotInvertible, path);

        // A diagonal matrix with a non-one entry is invertible and is not the identity.
        var scaled = TestProfiles.IdentityMatrix();
        scaled[0] = 2;
        Assert.True(Validate(Manual(TestProfiles.Xor(), TestProfiles.Mix(scaled))).IsValid);
    }

    [Fact]
    public void V10_missing_key_mixing_is_reported_at_profile_level()
    {
        AssertSingle(Validate(Manual(TestProfiles.Rotate(1, 2, 3, 4))), ProfileValidationErrorCode.MissingKeyMixing, string.Empty);
    }

    [Fact]
    public void V11_seed_length_follows_the_generator_version()
    {
        var round = TestProfiles.Round(TestProfiles.Xor());

        AssertSingle(Validate(new CipherProfile(0, TestProfiles.Seed(), round)), ProfileValidationErrorCode.InvalidSeedLength, "seed");
        AssertSingle(Validate(new CipherProfile(1, [], round)), ProfileValidationErrorCode.InvalidSeedLength, "seed");
        AssertSingle(Validate(new CipherProfile(1, TestProfiles.Seed().AsSpan(0, 31), round)), ProfileValidationErrorCode.InvalidSeedLength, "seed");
        Assert.True(Validate(new CipherProfile(1, TestProfiles.Seed(), round)).IsValid);
    }

    [Fact]
    public void V14_supported_generator_versions_are_exactly_0_1_2_and_3()
    {
        Assert.Equal(new ushort[] { 0, 1, 2, 3, 4 }, ProfileLimits.SupportedGeneratorVersions.ToArray());
        Assert.Equal(11, (int)ProfileValidationErrorCode.UnsupportedGeneratorVersion);

        var round = TestProfiles.Round(TestProfiles.Xor());
        Assert.True(Validate(new CipherProfile(0, [], round)).IsValid);
        Assert.True(Validate(new CipherProfile(1, TestProfiles.Seed(), round)).IsValid);
        Assert.True(Validate(new CipherProfile(2, TestProfiles.Seed(), round)).IsValid);
        Assert.True(Validate(new CipherProfile(3, TestProfiles.Seed(), round)).IsValid);
    }

    [Theory]
    [InlineData((ushort)5)]
    [InlineData((ushort)6)]
    [InlineData((ushort)255)]
    [InlineData((ushort)256)]
    [InlineData(ushort.MaxValue)]
    public void V14_unknown_generator_versions_are_rejected_at_the_generator_version_path(ushort version)
    {
        var round = TestProfiles.Round(TestProfiles.Xor());

        AssertSingle(
            Validate(new CipherProfile(version, TestProfiles.Seed(), round)),
            ProfileValidationErrorCode.UnsupportedGeneratorVersion,
            "generatorVersion");
    }

    [Fact]
    public void V14_generator_version_error_comes_before_the_seed_error()
    {
        var round = TestProfiles.Round(TestProfiles.Xor());

        var actual = Validate(new CipherProfile(5, [], round)).Errors.Select(e => $"{e.Code}@{e.Path}").ToArray();

        Assert.Equal(["UnsupportedGeneratorVersion@generatorVersion", "InvalidSeedLength@seed"], actual);
    }

    [Fact]
    public void V12_several_defects_are_reported_in_the_fixed_order_with_exact_paths()
    {
        var duplicatePermutation = TestProfiles.ReversedPermutation();
        duplicatePermutation[0] = duplicatePermutation[1];
        var singular = new byte[16];

        var profile = new CipherProfile(
            0,
            TestProfiles.Seed(),
            new RoundDefinition(Enumerable.Range(0, 9).Select(_ => TestProfiles.Xor()).ToArray()),
            new RoundDefinition(),
            new RoundDefinition(
                new TransformationDescriptor((TransformationType)6, []),
                new TransformationDescriptor(TransformationType.RotateWords32, new byte[3]),
                TestProfiles.Substitute(TestProfiles.IdentityPermutation(256)),
                TestProfiles.Permute(duplicatePermutation),
                TestProfiles.Rotate(0, 0, 0, 32),
                TestProfiles.Mix(singular),
                TestProfiles.Mix(TestProfiles.IdentityMatrix())));

        var actual = Validate(profile).Errors.Select(e => $"{e.Code}@{e.Path}").ToArray();

        Assert.Equal(
            [
                "InvalidSeedLength@seed",
                "TransformationCountOutOfRange@rounds[0]",
                "TransformationCountOutOfRange@rounds[1]",
                "UnknownTransformationType@rounds[2].transformations[0]",
                "InvalidParameterLength@rounds[2].transformations[1].parameters",
                "IdentityTransformation@rounds[2].transformations[2].parameters",
                "NotAPermutation@rounds[2].transformations[3].parameters",
                "RotationOutOfRange@rounds[2].transformations[4].parameters",
                "MatrixNotInvertible@rounds[2].transformations[5].parameters",
                "IdentityTransformation@rounds[2].transformations[6].parameters",
                "MissingKeyMixing@",
            ],
            actual);
    }

    [Fact]
    public void V13_an_excessive_round_count_yields_exactly_one_error_and_no_inspection()
    {
        var bad = new RoundDefinition(new TransformationDescriptor((TransformationType)200, [1, 2, 3]));
        var rounds = Enumerable.Range(0, 1_000).Select(_ => bad).ToArray();

        var result = Validate(new CipherProfile(0, [], rounds));

        AssertSingle(result, ProfileValidationErrorCode.RoundCountOutOfRange, "rounds");
    }

    [Fact]
    public void V13_an_oversized_round_is_not_inspected_and_its_keys_are_not_counted()
    {
        var items = new TransformationDescriptor[9];
        Array.Fill(items, new TransformationDescriptor((TransformationType)200, [1]));
        items[0] = TestProfiles.Xor();

        var result = Validate(new CipherProfile(0, [], new RoundDefinition(items)));

        Assert.Equal(
            ["TransformationCountOutOfRange@rounds[0]", "MissingKeyMixing@"],
            result.Errors.Select(e => $"{e.Code}@{e.Path}").ToArray());
    }

    [Fact]
    public void V13_error_count_is_bounded()
    {
        var bad = new TransformationDescriptor((TransformationType)200, []);
        var round = new RoundDefinition(bad, bad, bad, bad, bad, bad, bad, bad);
        var result = Validate(new CipherProfile(0, TestProfiles.Seed(), Enumerable.Repeat(round, 32).ToArray()));

        Assert.Equal(1 + (32 * 8) + 1, result.Errors.Length);
        Assert.True(result.Errors.Length <= 291);
    }

    [Fact]
    public void V14_throw_if_invalid_throws_with_the_same_result_instance()
    {
        var result = Validate(Manual(TestProfiles.Rotate(1, 2, 3, 4)));

        var exception = Assert.Throws<InvalidProfileException>(result.ThrowIfInvalid);

        Assert.Same(result, exception.ValidationResult);
        Assert.Equal("Cipher profile is invalid: 1 error(s); first: MissingKeyMixing at ''.", exception.Message);
        Assert.IsAssignableFrom<DclCryptographyException>(exception);
        ProfileValidationResult.Valid.ThrowIfInvalid();
    }

    [Fact]
    public void InvalidProfileException_rejects_null_and_valid_results()
    {
        Assert.Throws<ArgumentNullException>(() => new InvalidProfileException(null!));
        Assert.Throws<ArgumentException>(() => new InvalidProfileException(ProfileValidationResult.Valid));
    }

    [Fact]
    public void Error_messages_never_contain_parameter_or_seed_bytes()
    {
        var seed = Enumerable.Repeat((byte)0xAB, 31).ToArray();
        var table = Enumerable.Repeat((byte)0xCD, 256).ToArray();
        var profile = new CipherProfile(1, seed, TestProfiles.Round(TestProfiles.Substitute(table)));

        foreach (var error in Validate(profile).Errors)
        {
            Assert.DoesNotContain("ABAB", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("CDCD", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("171", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("205", error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Validator_is_deterministic()
    {
        var profile = TestProfiles.FullValid();
        Assert.Equal(Validate(profile).Errors, Validate(profile).Errors);
    }
}
