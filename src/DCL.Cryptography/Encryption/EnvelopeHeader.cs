using System.Buffers.Binary;

namespace DCL.Cryptography.Encryption;

/// <summary>The parsed public header of an envelope (AEAD_SPECIFICATION.md section 2). Holds public values only.</summary>
internal readonly struct EnvelopeHeader
{
    public const int MagicOffset = 0;
    public const int VersionOffset = 4;
    public const int ModeOffset = 5;
    public const int AeadIdOffset = 6;
    public const int FlagsOffset = 7;
    public const int GeneratorVersionOffset = 8;
    public const int SaltOffset = 10;
    public const int SaltLength = 32;
    public const int NonceOffset = 42;
    public const int NonceLength = 12;
    public const int SeedOffset = 54;
    public const int SeedLength = 32;
    public const int PayloadLengthOffset = 86;

    private static ReadOnlySpan<byte> Magic => "DCLX"u8;

    private EnvelopeHeader(DclMode mode, AeadAlgorithm algorithm, ushort generatorVersion, int payloadLength)
    {
        Mode = mode;
        Algorithm = algorithm;
        GeneratorVersion = generatorVersion;
        PayloadLength = payloadLength;
    }

    public DclMode Mode { get; }

    public AeadAlgorithm Algorithm { get; }

    public ushort GeneratorVersion { get; }

    public int PayloadLength { get; }

    /// <summary>Returns whether <paramref name="payloadLength"/> is structurally valid for <paramref name="mode"/>.</summary>
    public static bool IsValidPayloadLength(DclMode mode, long payloadLength) =>
        mode == DclMode.AeadOnly
            ? payloadLength is >= 0 and <= EnvelopeLimits.MaxPlaintextLength
            : payloadLength is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payloadLength % 16 == 0;

    /// <summary>Bounded public parse. Allocates nothing and uses no key. The envelope length is taken from the span.</summary>
    public static EnvelopeHeader Parse(ReadOnlySpan<byte> envelope) => Parse(envelope, envelope.Length);

    /// <summary>Bounded public parse against a claimed total length (test seam for lengths that cannot be allocated).</summary>
    /// <exception cref="EnvelopeFormatException">The header is not canonical or the total length is not exactly <c>106 + P</c>.</exception>
    public static EnvelopeHeader Parse(ReadOnlySpan<byte> header, long totalLength)
    {
        if (header.Length < EnvelopeLimits.HeaderLength || totalLength < EnvelopeLimits.HeaderLength)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.TooShort);
        }

        if (!header.Slice(MagicOffset, 4).SequenceEqual(Magic))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.Magic);
        }

        if (header[VersionOffset] != 0)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.Version);
        }

        var modeByte = header[ModeOffset];
        if (modeByte is < 1 or > 2)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.Mode);
        }

        var aeadByte = header[AeadIdOffset];
        if (aeadByte is < 1 or > 2)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.AeadId);
        }

        if (header[FlagsOffset] != 0)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.Flags);
        }

        var mode = (DclMode)modeByte;
        var generatorVersion = BinaryPrimitives.ReadUInt16BigEndian(header[GeneratorVersionOffset..]);
        if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.GeneratorVersion);
        }

        if (mode == DclMode.AeadOnly && header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.Seed);
        }

        var payload = BinaryPrimitives.ReadUInt32BigEndian(header[PayloadLengthOffset..]);
        if (!IsValidPayloadLength(mode, payload))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.PayloadLength);
        }

        if (totalLength != EnvelopeLimits.Overhead + (long)payload)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.TotalLength);
        }

        return new EnvelopeHeader(mode, (AeadAlgorithm)aeadByte, generatorVersion, (int)payload);
    }

    /// <summary>Applies the caller policy; no fallback of any kind.</summary>
    /// <exception cref="EnvelopeFormatException">The policy does not allow this header.</exception>
    public void CheckPolicy(DecryptionPolicy policy)
    {
        if (!policy.AllowsMode(Mode))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.PolicyMode);
        }

        if (!policy.AllowsAlgorithm(Algorithm))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.PolicyAead);
        }

        if (Mode == DclMode.DclInsideAead && !policy.AllowsGeneratorVersion(GeneratorVersion))
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.PolicyGeneratorVersion);
        }

        if (PayloadLength > policy.MaxPayloadLength)
        {
            throw new EnvelopeFormatException(EnvelopeFormatReason.PolicyPayloadLength);
        }
    }
}
