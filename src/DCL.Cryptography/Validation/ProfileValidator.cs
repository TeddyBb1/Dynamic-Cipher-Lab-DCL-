using System.Collections.Immutable;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;

namespace DCL.Cryptography.Validation;

/// <summary>
/// Checks every correctness and bounds rule of a <see cref="CipherProfile"/> and returns all violations in a fixed order:
/// generator version (path <c>generatorVersion</c>), seed length (<c>seed</c>), round count (<c>rounds</c>),
/// then each round in order (its transformation count, then each transformation in order), and last the missing key mixing (empty path).
/// It checks that each transformation is a known, non-identity bijection with well-formed parameters; it does not measure cryptographic quality.
/// Stateless and thread-safe.
/// </summary>
public sealed class ProfileValidator
{
    /// <summary>Validates <paramref name="profile"/>.</summary>
    /// <param name="profile">The profile to check.</param>
    /// <returns>The result; <see cref="ProfileValidationResult.Valid"/> when there are no errors.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    public ProfileValidationResult Validate(CipherProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var errors = ImmutableArray.CreateBuilder<ProfileValidationError>();

        ValidateGeneratorVersion(profile, errors);
        ValidateSeed(profile, errors);

        var roundCount = profile.Rounds.Length;
        if (roundCount is < ProfileLimits.MinRounds or > ProfileLimits.MaxRounds)
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.RoundCountOutOfRange,
                "rounds",
                $"The number of rounds must be between {ProfileLimits.MinRounds} and {ProfileLimits.MaxRounds}; found {roundCount}."));
            if (roundCount > ProfileLimits.MaxRounds)
            {
                return Finish(errors);
            }
        }

        var keyMixingFound = false;
        for (var i = 0; i < roundCount; i++)
        {
            keyMixingFound |= ValidateRound(profile.Rounds[i], i, errors);
        }

        if (roundCount >= ProfileLimits.MinRounds && !keyMixingFound)
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.MissingKeyMixing,
                string.Empty,
                "The profile must contain at least one XorRoundKey transformation."));
        }

        return Finish(errors);
    }

    private static ProfileValidationResult Finish(ImmutableArray<ProfileValidationError>.Builder errors) =>
        errors.Count == 0 ? ProfileValidationResult.Valid : new ProfileValidationResult(errors.ToImmutable());

    private static void ValidateGeneratorVersion(CipherProfile profile, ImmutableArray<ProfileValidationError>.Builder errors)
    {
        if (!ProfileLimits.IsSupportedGeneratorVersion(profile.GeneratorVersion))
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.UnsupportedGeneratorVersion,
                "generatorVersion",
                $"The generator version {profile.GeneratorVersion} is not supported."));
        }
    }

    private static void ValidateSeed(CipherProfile profile, ImmutableArray<ProfileValidationError>.Builder errors)
    {
        var expected = profile.IsManual ? 0 : ProfileLimits.SeedSizeBytes;
        if (profile.Seed.Length != expected)
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.InvalidSeedLength,
                "seed",
                $"The seed must have {expected} bytes for this generator version; found {profile.Seed.Length}."));
        }
    }

    /// <summary>Validates one round and returns whether it contains an inspected XorRoundKey descriptor.</summary>
    private static bool ValidateRound(RoundDefinition round, int roundIndex, ImmutableArray<ProfileValidationError>.Builder errors)
    {
        var roundPath = $"rounds[{roundIndex}]";
        var count = round.Transformations.Length;
        if (count is < ProfileLimits.MinTransformationsPerRound or > ProfileLimits.MaxTransformationsPerRound)
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.TransformationCountOutOfRange,
                roundPath,
                $"The number of transformations per round must be between {ProfileLimits.MinTransformationsPerRound} and {ProfileLimits.MaxTransformationsPerRound}; found {count}."));
            if (count > ProfileLimits.MaxTransformationsPerRound)
            {
                return false;
            }
        }

        var keyMixingFound = false;
        for (var j = 0; j < count; j++)
        {
            var descriptor = round.Transformations[j];
            ValidateDescriptor(descriptor, $"{roundPath}.transformations[{j}]", errors);
            keyMixingFound |= descriptor.Type == TransformationType.XorRoundKey;
        }

        return keyMixingFound;
    }

    private static void ValidateDescriptor(TransformationDescriptor descriptor, string path, ImmutableArray<ProfileValidationError>.Builder errors)
    {
        if (!TransformationCatalog.IsKnown(descriptor.Type))
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.UnknownTransformationType,
                path,
                "The transformation type is not part of the catalogue."));
            return;
        }

        var parametersPath = path + ".parameters";
        var expectedLength = TransformationCatalog.GetParameterLength(descriptor.Type);
        var parameters = descriptor.Parameters.AsSpan();
        if (parameters.Length != expectedLength)
        {
            errors.Add(new ProfileValidationError(
                ProfileValidationErrorCode.InvalidParameterLength,
                parametersPath,
                $"The parameters of {descriptor.Type} must have {expectedLength} bytes; found {parameters.Length}."));
            return;
        }

        ProfileValidationError? error = descriptor.Type switch
        {
            TransformationType.SubstituteBytes => CheckPermutation(parameters, 256, parametersPath),
            TransformationType.PermuteBytes => CheckPermutation(parameters, 16, parametersPath),
            TransformationType.RotateWords32 => CheckRotations(parameters, parametersPath),
            TransformationType.MixColumnsGf256 => CheckMatrix(parameters, parametersPath),
            _ => null,
        };

        if (error is not null)
        {
            errors.Add(error);
        }
    }

    internal static ProfileValidationError? CheckPermutation(ReadOnlySpan<byte> table, int size, string path)
    {
        // stackalloc memory is not guaranteed to be zeroed (for example under [SkipLocalsInit]); this buffer is read before it is written.
        if (size is < 1 or > 256 || table.Length != size)
        {
            return new ProfileValidationError(ProfileValidationErrorCode.NotAPermutation, path, $"The table must be a permutation of 0..{size - 1}.");
        }

        Span<bool> seen = stackalloc bool[size];
        seen.Clear();
        var identity = true;
        for (var i = 0; i < table.Length; i++)
        {
            var value = table[i];
            if (value >= size || seen[value])
            {
                return new ProfileValidationError(
                    ProfileValidationErrorCode.NotAPermutation,
                    path,
                    $"The table must be a permutation of 0..{size - 1}.");
            }

            seen[value] = true;
            identity &= value == i;
        }

        return identity ? IdentityError(path) : null;
    }

    internal static ProfileValidationError? CheckRotations(ReadOnlySpan<byte> amounts, string path)
    {
        var allZero = true;
        foreach (var amount in amounts)
        {
            if (amount > 31)
            {
                return new ProfileValidationError(
                    ProfileValidationErrorCode.RotationOutOfRange,
                    path,
                    "Each rotation amount must be between 0 and 31.");
            }

            allZero &= amount == 0;
        }

        return allZero ? IdentityError(path) : null;
    }

    internal static ProfileValidationError? CheckMatrix(ReadOnlySpan<byte> matrix, string path)
    {
        Span<byte> inverse = stackalloc byte[16];
        if (!Gf256.TryInvert4x4(matrix, inverse))
        {
            return new ProfileValidationError(
                ProfileValidationErrorCode.MatrixNotInvertible,
                path,
                "The matrix must be invertible over GF(2^8).");
        }

        for (var i = 0; i < 16; i++)
        {
            var expected = (byte)(i % 5 == 0 ? 1 : 0);
            if (matrix[i] != expected)
            {
                return null;
            }
        }

        return IdentityError(path);
    }

    private static ProfileValidationError IdentityError(string path) => new(
        ProfileValidationErrorCode.IdentityTransformation,
        path,
        "The transformation is the identity and does nothing.");
}
