namespace DCL.Cryptography.Serialization;

/// <summary>Thrown when encoded profile bytes are structurally malformed.</summary>
public sealed class ProfileFormatException : DclCryptographyException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="error">The reason.</param>
    /// <param name="offset">The input offset at which the problem was detected.</param>
    public ProfileFormatException(ProfileFormatError error, int offset)
        : base($"Malformed cipher profile encoding: {error} at offset {offset}.")
    {
        Error = error;
        Offset = offset;
    }

    /// <summary>Gets the reason.</summary>
    public ProfileFormatError Error { get; }

    /// <summary>Gets the input offset at which the problem was detected.</summary>
    public int Offset { get; }
}
