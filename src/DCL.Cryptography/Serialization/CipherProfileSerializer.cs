using System.Buffers.Binary;
using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Serialization;

/// <summary>
/// Converts between a valid <see cref="CipherProfile"/> and its canonical DCLP v1 bytes, and computes the profile fingerprint.
/// Both directions validate, so no invalid profile is ever written or returned. Stateless and thread-safe.
/// </summary>
public sealed class CipherProfileSerializer
{
    private readonly ProfileValidator _validator;

    /// <summary>Creates a serializer that validates with <paramref name="validator"/>.</summary>
    /// <param name="validator">The validator.</param>
    /// <exception cref="ArgumentNullException"><paramref name="validator"/> is <see langword="null"/>.</exception>
    public CipherProfileSerializer(ProfileValidator validator)
    {
        ArgumentNullException.ThrowIfNull(validator);
        _validator = validator;
    }

    /// <summary>Validates <paramref name="profile"/> and returns its canonical encoding.</summary>
    /// <param name="profile">The profile to encode.</param>
    /// <returns>The encoding, in an array of exactly the encoded size.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidProfileException">The profile breaks a validation rule.</exception>
    public byte[] Serialize(CipherProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        _validator.Validate(profile).ThrowIfInvalid();

        var buffer = new byte[EncodedSize(profile)];
        var span = buffer.AsSpan();
        var offset = 0;

        CanonicalProfileFormat.Magic.CopyTo(span);
        offset += CanonicalProfileFormat.Magic.Length;
        span[offset++] = CanonicalProfileFormat.CurrentVersion;
        BinaryPrimitives.WriteUInt16BigEndian(span[offset..], profile.GeneratorVersion);
        offset += sizeof(ushort);
        span[offset++] = (byte)profile.Seed.Length;
        profile.Seed.AsSpan().CopyTo(span[offset..]);
        offset += profile.Seed.Length;
        span[offset++] = (byte)profile.Rounds.Length;

        foreach (var round in profile.Rounds)
        {
            span[offset++] = (byte)round.Transformations.Length;
            foreach (var transformation in round.Transformations)
            {
                span[offset++] = (byte)transformation.Type;
                BinaryPrimitives.WriteUInt16BigEndian(span[offset..], (ushort)transformation.Parameters.Length);
                offset += sizeof(ushort);
                transformation.Parameters.AsSpan().CopyTo(span[offset..]);
                offset += transformation.Parameters.Length;
            }
        }

        return buffer;
    }

    /// <summary>Parses and validates canonical profile bytes.</summary>
    /// <param name="data">The encoded profile. It is untrusted.</param>
    /// <returns>A valid profile that re-serializes to exactly <paramref name="data"/>.</returns>
    /// <exception cref="ProfileFormatException">The bytes are structurally malformed.</exception>
    /// <exception cref="InvalidProfileException">The bytes are well formed but the profile breaks a validation rule.</exception>
    public CipherProfile Deserialize(ReadOnlySpan<byte> data)
    {
        var profile = Parse(data);
        _validator.Validate(profile).ThrowIfInvalid();
        return profile;
    }

    /// <summary>Computes the fingerprint: lowercase hexadecimal SHA-256 of the canonical encoding (64 characters).</summary>
    /// <param name="profile">The profile to fingerprint.</param>
    /// <returns>The fingerprint.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidProfileException">The profile breaks a validation rule.</exception>
    public string ComputeFingerprint(CipherProfile profile) =>
        Convert.ToHexStringLower(SHA256.HashData(Serialize(profile)));

    private static int EncodedSize(CipherProfile profile)
    {
        var size = CanonicalProfileFormat.FixedHeaderBytes + profile.Seed.Length + 1;
        foreach (var round in profile.Rounds)
        {
            size += 1;
            foreach (var transformation in round.Transformations)
            {
                size += 3 + transformation.Parameters.Length;
            }
        }

        return size;
    }

    private static CipherProfile Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length > CanonicalProfileFormat.MaxEncodedBytes)
        {
            throw new ProfileFormatException(ProfileFormatError.InputTooLarge, 0);
        }

        var offset = 0;

        var magic = Take(data, ref offset, CanonicalProfileFormat.Magic.Length);
        if (!magic.SequenceEqual(CanonicalProfileFormat.Magic))
        {
            throw new ProfileFormatException(ProfileFormatError.InvalidMagic, 0);
        }

        var versionOffset = offset;
        if (Take(data, ref offset, 1)[0] != CanonicalProfileFormat.CurrentVersion)
        {
            throw new ProfileFormatException(ProfileFormatError.UnsupportedFormatVersion, versionOffset);
        }

        var generatorVersion = BinaryPrimitives.ReadUInt16BigEndian(Take(data, ref offset, sizeof(ushort)));

        var seedLengthOffset = offset;
        int seedLength = Take(data, ref offset, 1)[0];
        if (seedLength != 0 && seedLength != ProfileLimits.SeedSizeBytes)
        {
            throw new ProfileFormatException(ProfileFormatError.InvalidSeedLength, seedLengthOffset);
        }

        var seed = Take(data, ref offset, seedLength);

        var roundCountOffset = offset;
        int roundCount = Take(data, ref offset, 1)[0];
        if (roundCount is < ProfileLimits.MinRounds or > ProfileLimits.MaxRounds)
        {
            throw new ProfileFormatException(ProfileFormatError.RoundCountOutOfRange, roundCountOffset);
        }

        var rounds = new RoundDefinition[roundCount];
        for (var i = 0; i < roundCount; i++)
        {
            rounds[i] = ParseRound(data, ref offset);
        }

        if (offset != data.Length)
        {
            throw new ProfileFormatException(ProfileFormatError.TrailingData, offset);
        }

        return new CipherProfile(generatorVersion, seed, rounds);
    }

    private static RoundDefinition ParseRound(ReadOnlySpan<byte> data, ref int offset)
    {
        var countOffset = offset;
        int count = Take(data, ref offset, 1)[0];
        if (count is < ProfileLimits.MinTransformationsPerRound or > ProfileLimits.MaxTransformationsPerRound)
        {
            throw new ProfileFormatException(ProfileFormatError.TransformationCountOutOfRange, countOffset);
        }

        var items = new TransformationDescriptor[count];
        for (var j = 0; j < count; j++)
        {
            var type = (TransformationType)Take(data, ref offset, 1)[0];

            var lengthOffset = offset;
            int length = BinaryPrimitives.ReadUInt16BigEndian(Take(data, ref offset, sizeof(ushort)));
            if (length > ProfileLimits.MaxParameterBytes)
            {
                throw new ProfileFormatException(ProfileFormatError.ParameterLengthOutOfRange, lengthOffset);
            }

            items[j] = new TransformationDescriptor(type, Take(data, ref offset, length));
        }

        return new RoundDefinition(items);
    }

    /// <summary>Returns the next <paramref name="count"/> bytes and advances <paramref name="offset"/>, or throws <see cref="ProfileFormatError.Truncated"/> at the field offset.</summary>
    private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> data, ref int offset, int count)
    {
        if (count > data.Length - offset)
        {
            throw new ProfileFormatException(ProfileFormatError.Truncated, offset);
        }

        var slice = data.Slice(offset, count);
        offset += count;
        return slice;
    }
}
