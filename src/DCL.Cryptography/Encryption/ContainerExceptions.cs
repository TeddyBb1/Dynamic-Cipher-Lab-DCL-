namespace DCL.Cryptography.Encryption;

/// <summary>The public structural reason of an <see cref="ContainerFormatException"/>. Names a public field only; never a secret-derived value.</summary>
public enum ContainerFormatReason
{
    /// <summary>The input is shorter than the 96-byte header.</summary>
    TooShort = 1,

    /// <summary>The magic is not <c>DCLC</c>.</summary>
    Magic,

    /// <summary>The container format version is not 1.</summary>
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

    /// <summary>The total length is not exactly <c>112 + P</c> (truncated or trailing bytes).</summary>
    TotalLength,

    /// <summary>The policy does not allow the mode.</summary>
    PolicyMode,

    /// <summary>The policy does not allow the AEAD algorithm.</summary>
    PolicyAead,

    /// <summary>The policy does not allow the generator version.</summary>
    PolicyGeneratorVersion,

    /// <summary>The payload length exceeds the policy maximum.</summary>
    PolicyPayloadLength,

    /// <summary>The key schedule version is not 1.</summary>
    KeyScheduleVersion,
}

/// <summary>"Format rejected": a check on public structure failed before any key was used. Carries the structural reason only.</summary>
public sealed class ContainerFormatException : DclCryptographyException
{
    internal ContainerFormatException(ContainerFormatReason reason)
        : base($"Container format rejected: {reason}.")
    {
        Reason = reason;
    }

    /// <summary>Gets the structural reason.</summary>
    public ContainerFormatReason Reason { get; }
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
