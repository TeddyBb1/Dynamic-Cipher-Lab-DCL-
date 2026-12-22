namespace DCL.Cryptography.Encryption;

/// <summary>The public structural reason of an <see cref="EnvelopeFormatException"/>. Names a public field only; never a secret-derived value.</summary>
public enum EnvelopeFormatReason
{
    /// <summary>The input is shorter than the 90-byte header (or the minimum envelope).</summary>
    TooShort = 1,

    /// <summary>The magic is not <c>DCLX</c>.</summary>
    Magic,

    /// <summary>The envelope version is not 0.</summary>
    Version,

    /// <summary>The mode is not 1 or 2.</summary>
    Mode,

    /// <summary>The AEAD id is not 1 or 2.</summary>
    AeadId,

    /// <summary>A flag bit is set.</summary>
    Flags,

    /// <summary>The generator version is not valid for the mode.</summary>
    GeneratorVersion,

    /// <summary>The seed is non-zero in mode 1.</summary>
    Seed,

    /// <summary>The payload length is out of range or not valid for the mode.</summary>
    PayloadLength,

    /// <summary>The total length is not exactly <c>106 + P</c> (truncated or trailing bytes).</summary>
    TotalLength,

    /// <summary>The policy does not allow the mode.</summary>
    PolicyMode,

    /// <summary>The policy does not allow the AEAD algorithm.</summary>
    PolicyAead,

    /// <summary>The policy does not allow the generator version.</summary>
    PolicyGeneratorVersion,

    /// <summary>The payload length exceeds the policy maximum.</summary>
    PolicyPayloadLength,
}

/// <summary>"Format rejected": a check on public structure failed before any key was used. Carries the structural reason only.</summary>
public sealed class EnvelopeFormatException : DclCryptographyException
{
    internal EnvelopeFormatException(EnvelopeFormatReason reason)
        : base($"Envelope format rejected: {reason}.")
    {
        Reason = reason;
    }

    /// <summary>Gets the structural reason.</summary>
    public EnvelopeFormatReason Reason { get; }
}

/// <summary>"Decryption failed": anything after key use. One type, one constant message, no reason.</summary>
public sealed class DecryptionFailedException : DclCryptographyException
{
    /// <summary>The constant message of every instance.</summary>
    public const string ConstantMessage = "Decryption failed.";

    internal DecryptionFailedException()
        : base(ConstantMessage)
    {
    }
}
