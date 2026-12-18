using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Deterministic, versioned generator of explicit <see cref="CipherProfile"/> objects (generator version 3). EXPERIMENTAL.
/// <para>
/// Identical to <see cref="CipherProfileGeneratorV2"/> (affine-equivalent AES S-boxes, same permutation, rotation and order draws) except for two things: the HMAC-SHA256
/// stream label <c>DCL-128/v3/profile</c> and step D, where the mixing matrix is a Cauchy matrix <c>1 / (x[i] XOR y[j])</c> over eight distinct field elements
/// chosen by a partial Fisher-Yates shuffle. Every such matrix is MDS (differential and linear branch number 5) by the Cauchy determinant argument, with no rejection.
/// This is established mathematics, not a new primitive; it does not make the experimental cipher secure and is not claimed to be more secure than AES.
/// See GENERATOR_V3_SPECIFICATION.md. Stateless and thread-safe.
/// </para>
/// </summary>
public static class CipherProfileGeneratorV3
{
    /// <summary>The generator version this class implements.</summary>
    public const ushort Version = 3;

    /// <summary>The seed length in bytes.</summary>
    public const int SeedLength = ProfileLimits.SeedSizeBytes;

    /// <summary>Number of rounds of every generated profile.</summary>
    public const int RoundCount = 8;

    /// <summary>Number of descriptors per round.</summary>
    public const int TransformationsPerRound = 5;

    /// <summary>Maximum candidate attempts per rejection-sampled parameter set (matrix A, matrix B, permutation, rotation). The Cauchy matrix is never rejected.</summary>
    public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;

    /// <summary>Maximum seeds <see cref="GenerateFresh()"/> tries when a deterministic bound is exhausted.</summary>
    public const int MaxFreshSeedAttempts = 4;

    /// <summary>Generates the profile for <paramref name="seed"/>. The same seed always yields the same profile on every platform.</summary>
    /// <param name="seed">Exactly 32 bytes; copied before use.</param>
    /// <returns>A validated, immutable profile with generator version 3 and a copy of the seed.</returns>
    /// <exception cref="ArgumentException"><paramref name="seed"/> does not have 32 bytes.</exception>
    /// <exception cref="ProfileGenerationException">A fixed generation bound was exhausted.</exception>
    public static CipherProfile Generate(ReadOnlySpan<byte> seed)
    {
        RequireSeedLength(seed);
        var snapshot = seed.ToArray();
        return Generate(snapshot, new HmacSha256ByteStream(snapshot, HmacSha256ByteStream.LabelV3), out _);
    }

    /// <summary>Generates a profile from 32 fresh bytes of <see cref="RandomNumberGenerator"/>. The profile carries the seed that was used.</summary>
    /// <returns>A validated profile. Distinct calls are not guaranteed to differ, and the seed is not a secret.</returns>
    /// <exception cref="ProfileGenerationException">Up to <see cref="MaxFreshSeedAttempts"/> fresh seeds all exhausted a fixed bound.</exception>
    public static CipherProfile GenerateFresh() =>
        GenerateFresh(() => RandomNumberGenerator.GetBytes(SeedLength), seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV3));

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
    /// decoding never calls it, and a profile labelled version 3 is not proof of origin, authenticity or S-box quality.
    /// </summary>
    /// <param name="profile">The profile to check.</param>
    /// <returns><see langword="true"/> only for generator version 3 with a 32-byte seed whose regenerated profile is equal.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    public static bool MatchesGeneratedProfile(CipherProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.GeneratorVersion != Version || profile.Seed.Length != SeedLength)
        {
            return false;
        }

        try
        {
            return Generate(profile.Seed.AsSpan()).Equals(profile);
        }
        catch (ProfileGenerationException)
        {
            return false;
        }
    }

    /// <summary>Generation core over an arbitrary byte source (internal: tests inject scripted sources).</summary>
    internal static CipherProfile Generate(byte[] seedSnapshot, IByteSource source, out GenerationStatisticsV3 statistics)
    {
        int aRej = 0, bRej = 0, permRej = 0, rotRej = 0;
        var rounds = new RoundDefinition[RoundCount];
        Span<byte> table = stackalloc byte[256];
        Span<byte> permutation = stackalloc byte[16];
        Span<byte> rotation = stackalloc byte[4];
        Span<byte> matrix = stackalloc byte[16];

        for (var round = 0; round < RoundCount; round++)
        {
            // Step A (version 3): matrix A, matrix B, byte u, byte v, then the affine S-box. Steps B, C and E are the version 1 draws, in the same order; step D is the Cauchy matrix.
            aRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var a);
            bRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);
            var u = source.Next();
            var v = source.Next();
            AffineSBoxBuilder.Build(a, u, b, v, table);

            permRej += ProfileParts.DrawPermutation(source, permutation, 16, "p");
            rotRej += ProfileParts.DrawRotation(source, rotation);
            CauchyMatrix.Draw(source, matrix); // step D (version 3): exactly eight bounded draws, no rejection
            rounds[round] = ProfileParts.AssembleRound(source, table, permutation, rotation, matrix);
        }

        var profile = new CipherProfile(Version, seedSnapshot, rounds);
        new ProfileValidator().Validate(profile).ThrowIfInvalid();
        statistics = new GenerationStatisticsV3(aRej, bRej, permRej, rotRej, source.BlocksProduced, source.BytesConsumed);
        return profile;
    }

    private static void RequireSeedLength(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedLength)
        {
            throw new ArgumentException($"The seed must have exactly {SeedLength} bytes; found {seed.Length}.", nameof(seed));
        }
    }
}
