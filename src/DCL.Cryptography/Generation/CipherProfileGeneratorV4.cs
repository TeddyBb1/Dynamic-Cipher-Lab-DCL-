using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Deterministic, versioned generator of explicit <see cref="CipherProfile"/> objects (generator version 4). EXPERIMENTAL.
/// <para>
/// Layer-aware: the S-box is exactly the version 2/3 affine AES S-box, the byte permutation is column-complete (the four bytes of every input column go to four different
/// columns, 24 bounded draws), the four word rotations are multiples of 8 bits (byte permutations), the mixing matrix is the version 3 Cauchy MDS matrix and the order of the
/// three transformations is the version 3 shuffle. With these choices every round layer is a product of byte permutations and the column-wise MDS map, so its differential
/// and linear byte-weight branch numbers are exactly 5 (GENERATOR_V4_SPECIFICATION.md, Theorem 2). This is established mathematics applied to a fixed architecture; it does not
/// make the experimental cipher secure and is not claimed to be more secure than AES. Stateless and thread-safe.
/// </para>
/// </summary>
public static class CipherProfileGeneratorV4
{
    /// <summary>The generator version this class implements.</summary>
    public const ushort Version = 4;

    /// <summary>The seed length in bytes.</summary>
    public const int SeedLength = ProfileLimits.SeedSizeBytes;

    /// <summary>Number of rounds of every generated profile.</summary>
    public const int RoundCount = 8;

    /// <summary>Number of descriptors per round.</summary>
    public const int TransformationsPerRound = 5;

    /// <summary>Maximum candidate attempts per rejection-sampled parameter set (matrix A, matrix B, rotation). The column-complete permutation, the Cauchy matrix and the order are never rejected.</summary>
    public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;

    /// <summary>Maximum seeds <see cref="GenerateFresh()"/> tries when a deterministic bound is exhausted.</summary>
    public const int MaxFreshSeedAttempts = 4;

    /// <summary>Generates the profile for <paramref name="seed"/>. The same seed always yields the same profile on every platform.</summary>
    /// <param name="seed">Exactly 32 bytes; copied before use.</param>
    /// <returns>A validated, immutable profile with generator version 4 and a copy of the seed.</returns>
    /// <exception cref="ArgumentException"><paramref name="seed"/> does not have 32 bytes.</exception>
    /// <exception cref="ProfileGenerationException">A fixed generation bound was exhausted.</exception>
    public static CipherProfile Generate(ReadOnlySpan<byte> seed)
    {
        RequireSeedLength(seed);
        var snapshot = seed.ToArray();
        return Generate(snapshot, new HmacSha256ByteStream(snapshot, HmacSha256ByteStream.LabelV4), out _);
    }

    /// <summary>Generates a profile from 32 fresh bytes of <see cref="RandomNumberGenerator"/>. The profile carries the seed that was used.</summary>
    /// <returns>A validated profile. Distinct calls are not guaranteed to differ, and the seed is not a secret.</returns>
    /// <exception cref="ProfileGenerationException">Up to <see cref="MaxFreshSeedAttempts"/> fresh seeds all exhausted a fixed bound.</exception>
    public static CipherProfile GenerateFresh() =>
        GenerateFresh(() => RandomNumberGenerator.GetBytes(SeedLength), seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV4));

    /// <summary>The retry policy behind <see cref="GenerateFresh()"/>; internal so that tests can drive it with scripted seeds and sources.</summary>
    internal static CipherProfile GenerateFresh(Func<byte[]> seedProvider, Func<byte[], IByteSource> sourceFactory)
    {
        for (var attempt = 1; ; attempt++)
        {
            var seed = seedProvider();
            try
            {
                return Generate(seed, sourceFactory(seed), out _);
            }
            catch (ProfileGenerationException) when (attempt < MaxFreshSeedAttempts)
            {
                // Only deterministic exhaustion is retried, with a new seed; nothing else is caught.
            }
        }
    }

    /// <summary>
    /// Regenerates the profile from <paramref name="profile"/>'s own seed and compares it with <paramref name="profile"/>. This is an explicit provenance check;
    /// decoding never calls it, and a profile labelled version 4 is not proof of origin, authenticity or S-box quality.
    /// </summary>
    /// <param name="profile">The profile to check.</param>
    /// <returns><see langword="true"/> only for generator version 4 with a 32-byte seed whose regenerated profile is equal.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    public static bool MatchesGeneratedProfile(CipherProfile profile) => MatchesGeneratedProfile(profile, seed => Generate(seed));

    /// <summary>The provenance check behind <see cref="MatchesGeneratedProfile(CipherProfile)"/>; internal so that tests can inject a regeneration that fails. A <see cref="ProfileGenerationException"/> yields <see langword="false"/> (fail closed); any other exception propagates.</summary>
    internal static bool MatchesGeneratedProfile(CipherProfile profile, Func<byte[], CipherProfile> regenerate)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(regenerate);
        if (profile.GeneratorVersion != Version || profile.Seed.Length != SeedLength)
        {
            return false;
        }

        try
        {
            return regenerate(profile.Seed.AsSpan().ToArray()).Equals(profile);
        }
        catch (ProfileGenerationException)
        {
            return false;
        }
    }

    /// <summary>Generation core over an arbitrary byte source (internal: tests inject scripted sources).</summary>
    internal static CipherProfile Generate(byte[] seedSnapshot, IByteSource source, out GenerationStatisticsV4 statistics)
    {
        int aRej = 0, bRej = 0, rotRej = 0;
        var rounds = new RoundDefinition[RoundCount];
        Span<byte> table = stackalloc byte[256];
        Span<byte> permutation = stackalloc byte[16];
        Span<byte> rotation = stackalloc byte[4];
        Span<byte> matrix = stackalloc byte[16];

        for (var round = 0; round < RoundCount; round++)
        {
            // Step A: matrix A, matrix B, byte u, byte v, then the affine S-box (as versions 2 and 3). Step E (the order shuffle) is drawn inside AssembleRound, as in versions 1 to 3.
            aRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var a);
            bRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);
            var u = source.Next();
            var v = source.Next();
            AffineSBoxBuilder.Build(a, u, b, v, table);

            ColumnCompletePermutation.Draw(source, permutation); // step B (version 4): exactly 24 bounded draws, no rejection
            rotRej += DrawAlignedRotation(source, rotation); // step C (version 4): 8 * Sample(4) per word, all-zero rejected
            CauchyMatrix.Draw(source, matrix); // step D: exactly eight bounded draws, no rejection
            rounds[round] = ProfileParts.AssembleRound(source, table, permutation, rotation, matrix);
        }

        var profile = new CipherProfile(Version, seedSnapshot, rounds);
        new ProfileValidator().Validate(profile).ThrowIfInvalid();
        statistics = new GenerationStatisticsV4(aRej, bRej, rotRej, source.BlocksProduced, source.BytesConsumed);
        return profile;
    }

    /// <summary>
    /// Step C of version 4: four rotation amounts <c>8 * Sample(4)</c> (byte-aligned, so the rotation is a byte permutation); a candidate with all four amounts zero is rejected and
    /// redrawn, up to <see cref="MaxCandidateAttempts"/> candidates. Returns the number of rejected candidates.
    /// </summary>
    internal static int DrawAlignedRotation(IByteSource source, Span<byte> destination)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < 4; i++)
            {
                destination[i] = (byte)(8 * BoundedSampler.Sample(source, 4));
            }

            if (ProfileValidator.CheckRotations(destination, "r") is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    private static void RequireSeedLength(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedLength)
        {
            throw new ArgumentException($"The seed must have exactly {SeedLength} bytes; found {seed.Length}.", nameof(seed));
        }
    }
}
