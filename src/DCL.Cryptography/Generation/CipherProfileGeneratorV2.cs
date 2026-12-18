using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Deterministic, versioned generator of explicit <see cref="CipherProfile"/> objects (generator version 2). EXPERIMENTAL.
/// <para>
/// Identical to <see cref="CipherProfileGenerator"/> except for the substitution table of every round, which is an affine-equivalent variant of the AES S-box,
/// <c>S(x) = B(AES(A(x) XOR u)) XOR v</c>, with invertible GF(2) matrices <c>A</c>, <c>B</c> and bytes <c>u</c>, <c>v</c> drawn from the version 2 HMAC-SHA256 stream.
/// Every such table has differential uniformity 4, vectorial nonlinearity 112 and algebraic degree 7 by affine equivalence. This is established mathematics, not a new
/// primitive, and it does not make the experimental cipher secure. See GENERATOR_V2_SPECIFICATION.md. Stateless and thread-safe.
/// </para>
/// </summary>
public static class CipherProfileGeneratorV2
{
    /// <summary>The generator version this class implements.</summary>
    public const ushort Version = 2;

    /// <summary>The seed length in bytes.</summary>
    public const int SeedLength = ProfileLimits.SeedSizeBytes;

    /// <summary>Number of rounds of every generated profile.</summary>
    public const int RoundCount = 8;

    /// <summary>Number of descriptors per round.</summary>
    public const int TransformationsPerRound = 5;

    /// <summary>Maximum candidate attempts per parameter set (matrix A, matrix B, permutation, rotation, mixing matrix).</summary>
    public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;

    /// <summary>Maximum seeds <see cref="GenerateFresh()"/> tries when a deterministic bound is exhausted.</summary>
    public const int MaxFreshSeedAttempts = 4;

    /// <summary>Generates the profile for <paramref name="seed"/>. The same seed always yields the same profile on every platform.</summary>
    /// <param name="seed">Exactly 32 bytes; copied before use.</param>
    /// <returns>A validated, immutable profile with generator version 2 and a copy of the seed.</returns>
    /// <exception cref="ArgumentException"><paramref name="seed"/> does not have 32 bytes.</exception>
    /// <exception cref="ProfileGenerationException">A fixed generation bound was exhausted.</exception>
    public static CipherProfile Generate(ReadOnlySpan<byte> seed)
    {
        RequireSeedLength(seed);
        var snapshot = seed.ToArray();
        return Generate(snapshot, new HmacSha256ByteStream(snapshot, HmacSha256ByteStream.LabelV2), out _);
    }

    /// <summary>Generates a profile from 32 fresh bytes of <see cref="RandomNumberGenerator"/>. The profile carries the seed that was used.</summary>
    /// <returns>A validated profile. Distinct calls are not guaranteed to differ, and the seed is not a secret.</returns>
    /// <exception cref="ProfileGenerationException">Up to <see cref="MaxFreshSeedAttempts"/> fresh seeds all exhausted a fixed bound.</exception>
    public static CipherProfile GenerateFresh() =>
        GenerateFresh(() => RandomNumberGenerator.GetBytes(SeedLength), seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV2));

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
    /// decoding never calls it, and a profile labelled version 2 is not proof of origin, authenticity or S-box quality.
    /// </summary>
    /// <param name="profile">The profile to check.</param>
    /// <returns><see langword="true"/> only for generator version 2 with a 32-byte seed whose regenerated profile is equal.</returns>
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
    internal static CipherProfile Generate(byte[] seedSnapshot, IByteSource source, out GenerationStatisticsV2 statistics)
    {
        int aRej = 0, bRej = 0, permRej = 0, rotRej = 0, matRej = 0;
        var rounds = new RoundDefinition[RoundCount];
        Span<byte> table = stackalloc byte[256];
        Span<byte> permutation = stackalloc byte[16];
        Span<byte> rotation = stackalloc byte[4];
        Span<byte> matrix = stackalloc byte[16];

        for (var round = 0; round < RoundCount; round++)
        {
            // Step A (version 2): matrix A, matrix B, byte u, byte v, then the affine S-box. Steps B to E are the version 1 draws, in the same order.
            aRej += DrawInvertibleMatrix(source, out var a);
            bRej += DrawInvertibleMatrix(source, out var b);
            var u = source.Next();
            var v = source.Next();
            AffineSBoxBuilder.Build(a, u, b, v, table);

            permRej += ProfileParts.DrawPermutation(source, permutation, 16, "p");
            rotRej += ProfileParts.DrawRotation(source, rotation);
            matRej += ProfileParts.DrawMatrix(source, matrix);
            rounds[round] = ProfileParts.AssembleRound(source, table, permutation, rotation, matrix);
        }

        var profile = new CipherProfile(Version, seedSnapshot, rounds);
        new ProfileValidator().Validate(profile).ThrowIfInvalid();
        statistics = new GenerationStatisticsV2(aRej, bRej, permRej, rotRej, matRej, source.BlocksProduced, source.BytesConsumed);
        return profile;
    }

    /// <summary>Draws 8-byte candidates until one has rank 8 (identity is accepted); at most <see cref="MaxCandidateAttempts"/> candidates. Returns the rejected count.</summary>
    internal static int DrawInvertibleMatrix(IByteSource source, out BinaryMatrix8 matrix)
    {
        Span<byte> rows = stackalloc byte[BinaryMatrix8.Size];
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < rows.Length; i++)
            {
                rows[i] = source.Next();
            }

            var candidate = BinaryMatrix8.FromRows(rows);
            if (candidate.IsInvertible)
            {
                matrix = candidate;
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
