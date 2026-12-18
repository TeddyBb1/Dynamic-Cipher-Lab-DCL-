using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Deterministic, versioned generator of explicit <see cref="CipherProfile"/> objects (generator version 1). EXPERIMENTAL.
/// <para>
/// A public 32-byte seed selects, through an HMAC-SHA256 byte stream, 8 rounds of 5 descriptors each:
/// <c>XorRoundKey, SubstituteBytes</c>, then <c>PermuteBytes</c>, <c>RotateWords32</c> and <c>MixColumnsGf256</c> in a seed-dependent order.
/// Parameters are drawn in the fixed order substitution, permutation, rotation, matrix, order. No key is derived from the seed; the seed and profile are public.
/// See GENERATOR_V1_SPECIFICATION.md. Reversibility and diversity are research properties, not security claims. Stateless and thread-safe.
/// </para>
/// </summary>
public static class CipherProfileGenerator
{
    /// <summary>The generator version this class implements.</summary>
    public const ushort Version = 1;

    /// <summary>The seed length in bytes.</summary>
    public const int SeedLength = ProfileLimits.SeedSizeBytes;

    /// <summary>Number of rounds of every generated profile.</summary>
    public const int RoundCount = 8;

    /// <summary>Number of descriptors per round.</summary>
    public const int TransformationsPerRound = 5;

    /// <summary>Maximum candidate attempts per parameter set (substitution, permutation, rotation, matrix).</summary>
    public const int MaxCandidateAttempts = 128;

    /// <summary>Maximum seeds <see cref="GenerateFresh()"/> tries when a deterministic bound is exhausted.</summary>
    public const int MaxFreshSeedAttempts = 4;

    /// <summary>Generates the profile for <paramref name="seed"/>. The same seed always yields the same profile on every platform.</summary>
    /// <param name="seed">Exactly 32 bytes; copied before use.</param>
    /// <returns>A validated, immutable profile with generator version 1 and a copy of the seed.</returns>
    /// <exception cref="ArgumentException"><paramref name="seed"/> does not have 32 bytes.</exception>
    /// <exception cref="ProfileGenerationException">A fixed generation bound was exhausted.</exception>
    public static CipherProfile Generate(ReadOnlySpan<byte> seed)
    {
        RequireSeedLength(seed);
        var snapshot = seed.ToArray();
        return Generate(snapshot, new HmacSha256ByteStream(snapshot), out _);
    }

    /// <summary>Generates a profile from 32 fresh bytes of <see cref="RandomNumberGenerator"/>. The profile carries the seed that was used.</summary>
    /// <returns>A validated profile. Distinct calls are not guaranteed to differ, and the seed is not a secret.</returns>
    /// <exception cref="ProfileGenerationException">Up to <see cref="MaxFreshSeedAttempts"/> fresh seeds all exhausted a fixed bound.</exception>
    public static CipherProfile GenerateFresh() =>
        GenerateFresh(() => RandomNumberGenerator.GetBytes(SeedLength), seed => new HmacSha256ByteStream(seed));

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
    /// decoding never calls it, and a profile labelled version 1 is not proof that this generator produced it.
    /// </summary>
    /// <param name="profile">The profile to check.</param>
    /// <returns><see langword="true"/> only for generator version 1 with a 32-byte seed whose regenerated profile is equal.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidProfileException">Only if the generator itself produced an invalid profile (a defect, not reachable through input).</exception>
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
    internal static CipherProfile Generate(byte[] seedSnapshot, IByteSource source, out GenerationStatistics statistics)
    {
        int subRej = 0, permRej = 0, rotRej = 0, matRej = 0;
        var rounds = new RoundDefinition[RoundCount];
        Span<byte> table = stackalloc byte[256];
        Span<byte> permutation = stackalloc byte[16];
        Span<byte> rotation = stackalloc byte[4];
        Span<byte> matrix = stackalloc byte[16];
        Span<byte> order = stackalloc byte[3];

        for (var round = 0; round < RoundCount; round++)
        {
            // A to D in this fixed order, then E (type order). Bytes are consumed in exactly this order.
            subRej += DrawPermutation(source, table, 256, "s");
            permRej += DrawPermutation(source, permutation, 16, "p");
            rotRej += DrawRotation(source, rotation);
            matRej += DrawMatrix(source, matrix);
            order[0] = (byte)TransformationType.PermuteBytes;
            order[1] = (byte)TransformationType.RotateWords32;
            order[2] = (byte)TransformationType.MixColumnsGf256;
            BoundedSampler.Shuffle(source, order);

            var descriptors = new TransformationDescriptor[TransformationsPerRound];
            descriptors[0] = new TransformationDescriptor(TransformationType.XorRoundKey, []);
            descriptors[1] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);
            for (var k = 0; k < 3; k++)
            {
                descriptors[2 + k] = (TransformationType)order[k] switch
                {
                    TransformationType.PermuteBytes => new TransformationDescriptor(TransformationType.PermuteBytes, permutation),
                    TransformationType.RotateWords32 => new TransformationDescriptor(TransformationType.RotateWords32, rotation),
                    _ => new TransformationDescriptor(TransformationType.MixColumnsGf256, matrix),
                };
            }

            rounds[round] = new RoundDefinition(descriptors);
        }

        var profile = new CipherProfile(Version, seedSnapshot, rounds);
        new ProfileValidator().Validate(profile).ThrowIfInvalid();
        statistics = new GenerationStatistics(
            subRej,
            permRej,
            rotRej,
            matRej,
            source.BlocksProduced,
            source.BytesConsumed);
        return profile;
    }

    private static int DrawPermutation(IByteSource source, Span<byte> destination, int size, string kind)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < size; i++)
            {
                destination[i] = (byte)i;
            }

            BoundedSampler.Shuffle(source, destination[..size]);
            if (ProfileValidator.CheckPermutation(destination[..size], size, kind) is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    private static int DrawRotation(IByteSource source, Span<byte> destination)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < 4; i++)
            {
                destination[i] = (byte)BoundedSampler.Sample(source, 32);
            }

            if (ProfileValidator.CheckRotations(destination, "r") is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    private static int DrawMatrix(IByteSource source, Span<byte> destination)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < 16; i++)
            {
                destination[i] = source.Next();
            }

            if (ProfileValidator.CheckMatrix(destination, "m") is null)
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
