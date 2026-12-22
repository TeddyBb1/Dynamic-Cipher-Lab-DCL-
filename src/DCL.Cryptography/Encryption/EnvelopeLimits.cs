namespace DCL.Cryptography.Encryption;

/// <summary>Constants of the provisional M07 envelope (AEAD_SPECIFICATION.md).</summary>
public static class EnvelopeLimits
{
    /// <summary>Header length in bytes (the AAD).</summary>
    public const int HeaderLength = 90;

    /// <summary>Tag length in bytes.</summary>
    public const int TagLength = 16;

    /// <summary>Fixed overhead: header plus tag (total length is <c>106 + P</c>).</summary>
    public const int Overhead = HeaderLength + TagLength;

    /// <summary>Plaintext hard cap: 64 MiB.</summary>
    public const int MaxPlaintextLength = 64 * 1024 * 1024;

    /// <summary>Payload hard cap: 64 MiB plus one padding block.</summary>
    public const int MaxPayloadLength = MaxPlaintextLength + 16;

    /// <summary>Master key length in bytes.</summary>
    public const int MasterKeyLength = 32;
}
