namespace DCL.Cryptography.Domain;

/// <summary>The hard limits of a DCL-128 cipher profile. These values are part of the profile format.</summary>
public static class ProfileLimits
{
    /// <summary>Size of the cipher state and of one block, in bytes.</summary>
    public const int BlockSizeBytes = 16;

    /// <summary>Minimum number of rounds in a profile.</summary>
    public const int MinRounds = 1;

    /// <summary>Maximum number of rounds in a profile.</summary>
    public const int MaxRounds = 32;

    /// <summary>Minimum number of transformations in one round.</summary>
    public const int MinTransformationsPerRound = 1;

    /// <summary>Maximum number of transformations in one round.</summary>
    public const int MaxTransformationsPerRound = 8;

    /// <summary>Maximum number of parameter bytes of one transformation descriptor.</summary>
    public const int MaxParameterBytes = 256;

    /// <summary>Size of the seed of a generated profile, in bytes.</summary>
    public const int SeedSizeBytes = 32;

    /// <summary>Generator version that marks a manually built profile without a seed.</summary>
    public const ushort ManualGeneratorVersion = 0;

    /// <summary>Generator versions this library accepts: 0 (manual), 1, 2, 3 and 4. Any other version is rejected by the validator.</summary>
    public static ReadOnlySpan<ushort> SupportedGeneratorVersions => [0, 1, 2, 3, 4];

    /// <summary>Returns <see langword="true"/> if <paramref name="generatorVersion"/> is listed in <see cref="SupportedGeneratorVersions"/>.</summary>
    /// <param name="generatorVersion">The generator version to check.</param>
    public static bool IsSupportedGeneratorVersion(ushort generatorVersion) =>
        SupportedGeneratorVersions.Contains(generatorVersion);
}
