namespace DCL.Cryptography.Encryption;

/// <summary>Constants of the <c>.dcl</c> container format, version 1 (DCL_CONTAINER_SPECIFICATION.md).</summary>
public static class ContainerLimits
{
    /// <summary>The container format version written and accepted by this library.</summary>
    public const int FormatVersion = 1;

    /// <summary>The key schedule version written and accepted by this library (KEY_SCHEDULE_SPECIFICATION.md, labels <c>DCL-128/v1/...</c>).</summary>
    public const int KeyScheduleVersion = 1;

    /// <summary>The generator version written and accepted in mode 2 (mode 1 has no profile and carries 0).</summary>
    public const int GeneratorVersion = 4;

    /// <summary>Header length in bytes (the AAD).</summary>
    public const int HeaderLength = 96;

    /// <summary>Tag length in bytes.</summary>
    public const int TagLength = 16;

    /// <summary>Fixed overhead: header plus tag (total length is <c>112 + P</c>).</summary>
    public const int Overhead = HeaderLength + TagLength;

    /// <summary>Plaintext hard cap: 64 MiB.</summary>
    public const int MaxPlaintextLength = 64 * 1024 * 1024;

    /// <summary>Payload hard cap: 64 MiB plus one padding block.</summary>
    public const int MaxPayloadLength = MaxPlaintextLength + 16;

    /// <summary>The largest valid container file.</summary>
    public const int MaxContainerLength = Overhead + MaxPayloadLength;

    /// <summary>Master key length in bytes.</summary>
    public const int MasterKeyLength = 32;
}
