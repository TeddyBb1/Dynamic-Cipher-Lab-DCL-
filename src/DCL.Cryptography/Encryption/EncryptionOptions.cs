namespace DCL.Cryptography.Encryption;

/// <summary>Options of <see cref="DclEnvelope.Encrypt"/>. Immutable; holds no secret.</summary>
public sealed class EncryptionOptions
{
    /// <summary>Gets the default options: <see cref="DclMode.DclInsideAead"/> with <see cref="AeadAlgorithm.Aes256Gcm"/>.</summary>
    public static EncryptionOptions Default { get; } = new();

    /// <summary>Initializes the options.</summary>
    /// <param name="mode">The envelope mode.</param>
    /// <param name="algorithm">The AEAD algorithm.</param>
    /// <exception cref="ArgumentOutOfRangeException">A value is not a defined enum member.</exception>
    public EncryptionOptions(DclMode mode = DclMode.DclInsideAead, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
    {
        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (!Enum.IsDefined(algorithm))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        Mode = mode;
        Algorithm = algorithm;
    }

    /// <summary>Gets the envelope mode.</summary>
    public DclMode Mode { get; }

    /// <summary>Gets the AEAD algorithm.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <inheritdoc />
    public override string ToString() => $"EncryptionOptions({Mode}, {Algorithm})";
}
