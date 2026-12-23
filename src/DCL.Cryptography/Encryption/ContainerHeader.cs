using System.Buffers.Binary;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// The fixed 96-byte public header of a <c>.dcl</c> container, version 1 (DCL_CONTAINER_SPECIFICATION.md section 3): the only writer and the only parser of
/// the layout. Holds public values only. All integers are big-endian.
/// </summary>
internal readonly struct ContainerHeader
{
    public const int MagicOffset = 0;
    public const int VersionOffset = 4;
    public const int ModeOffset = 6;
    public const int AeadIdOffset = 7;
    public const int KeyScheduleVersionOffset = 8;
    public const int FlagsOffset = 9;
    public const int GeneratorVersionOffset = 10;
    public const int SaltOffset = 12;
    public const int SaltLength = 32;
    public const int NonceOffset = 44;
    public const int NonceLength = 12;
    public const int SeedOffset = 56;
    public const int SeedLength = 32;
    public const int PayloadLengthOffset = 88;

    private ContainerHeader(DclMode mode, AeadAlgorithm algorithm, ushort generatorVersion, int payloadLength)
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

    private static ReadOnlySpan<byte> Magic => "DCLC"u8;

    /// <summary>The generator version a canonical header carries for <paramref name="mode"/>.</summary>
    public static ushort GeneratorVersionFor(DclMode mode) => mode == DclMode.DclInsideAead ? (ushort)ContainerLimits.GeneratorVersion : (ushort)0;

    /// <summary>Returns whether <paramref name="payloadLength"/> is structurally valid for <paramref name="mode"/>.</summary>
    public static bool IsValidPayloadLength(DclMode mode, long payloadLength) =>
        mode == DclMode.AeadOnly
            ? payloadLength is >= 0 and <= ContainerLimits.MaxPlaintextLength
            : payloadLength is >= 16 and <= ContainerLimits.MaxPayloadLength && payloadLength % 16 == 0;

    /// <summary>Writes every fixed field; salt, nonce and seed are zero and are filled by the caller. <paramref name="header"/> must have 96 bytes.</summary>
    public static void Write(Span<byte> header, DclMode mode, AeadAlgorithm algorithm, int payloadLength)
    {
        header.Clear();
        Magic.CopyTo(header);
        BinaryPrimitives.WriteUInt16BigEndian(header[VersionOffset..], ContainerLimits.FormatVersion);
        header[ModeOffset] = (byte)mode;
        header[AeadIdOffset] = (byte)algorithm;
        header[KeyScheduleVersionOffset] = ContainerLimits.KeyScheduleVersion;
        BinaryPrimitives.WriteUInt16BigEndian(header[GeneratorVersionOffset..], GeneratorVersionFor(mode));
        BinaryPrimitives.WriteUInt64BigEndian(header[PayloadLengthOffset..], checked((ulong)payloadLength));
    }

    /// <summary>Bounded public parse. Allocates nothing and uses no key. The container length is taken from the span.</summary>
    public static ContainerHeader Parse(ReadOnlySpan<byte> container) => Parse(container, container.Length);

    /// <summary>Bounded public parse of the leading bytes against the real total length of the container.</summary>
    /// <exception cref="ContainerFormatException">The header is not canonical or the total length is not exactly <c>112 + P</c>.</exception>
    public static ContainerHeader Parse(ReadOnlySpan<byte> header, long totalLength)
    {
        if (header.Length < ContainerLimits.HeaderLength || totalLength < ContainerLimits.HeaderLength)
        {
            throw new ContainerFormatException(ContainerFormatReason.TooShort);
        }

        if (!header.Slice(MagicOffset, 4).SequenceEqual(Magic))
        {
            throw new ContainerFormatException(ContainerFormatReason.Magic);
        }

        if (BinaryPrimitives.ReadUInt16BigEndian(header[VersionOffset..]) != ContainerLimits.FormatVersion)
        {
            throw new ContainerFormatException(ContainerFormatReason.Version);
        }

        var modeByte = header[ModeOffset];
        if (modeByte is < 1 or > 2)
        {
            throw new ContainerFormatException(ContainerFormatReason.Mode);
        }

        var aeadByte = header[AeadIdOffset];
        if (aeadByte is < 1 or > 2)
        {
            throw new ContainerFormatException(ContainerFormatReason.AeadId);
        }

        if (header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion)
        {
            throw new ContainerFormatException(ContainerFormatReason.KeyScheduleVersion);
        }

        if (header[FlagsOffset] != 0)
        {
            throw new ContainerFormatException(ContainerFormatReason.Flags);
        }

        var mode = (DclMode)modeByte;
        var generatorVersion = BinaryPrimitives.ReadUInt16BigEndian(header[GeneratorVersionOffset..]);
        if (generatorVersion != GeneratorVersionFor(mode))
        {
            throw new ContainerFormatException(ContainerFormatReason.GeneratorVersion);
        }

        if (mode == DclMode.AeadOnly && header.Slice(SeedOffset, SeedLength).ContainsAnyExcept((byte)0))
        {
            throw new ContainerFormatException(ContainerFormatReason.Seed);
        }

        // The 64-bit field is compared with the cap before any conversion, so no later arithmetic can overflow.
        var payload = BinaryPrimitives.ReadUInt64BigEndian(header[PayloadLengthOffset..]);
        if (payload > ContainerLimits.MaxPayloadLength || !IsValidPayloadLength(mode, (long)payload))
        {
            throw new ContainerFormatException(ContainerFormatReason.PayloadLength);
        }

        if (totalLength != ContainerLimits.Overhead + (long)payload)
        {
            throw new ContainerFormatException(ContainerFormatReason.TotalLength);
        }

        return new ContainerHeader(mode, (AeadAlgorithm)aeadByte, generatorVersion, (int)payload);
    }

    /// <summary>Applies the caller policy; no fallback of any kind.</summary>
    /// <exception cref="ContainerFormatException">The policy does not allow this header.</exception>
    public void CheckPolicy(DecryptionPolicy policy)
    {
        if (!policy.AllowsMode(Mode))
        {
            throw new ContainerFormatException(ContainerFormatReason.PolicyMode);
        }

        if (!policy.AllowsAlgorithm(Algorithm))
        {
            throw new ContainerFormatException(ContainerFormatReason.PolicyAead);
        }

        if (Mode == DclMode.DclInsideAead && !policy.AllowsGeneratorVersion(GeneratorVersion))
        {
            throw new ContainerFormatException(ContainerFormatReason.PolicyGeneratorVersion);
        }

        if (PayloadLength > policy.MaxPayloadLength)
        {
            throw new ContainerFormatException(ContainerFormatReason.PolicyPayloadLength);
        }
    }
}
