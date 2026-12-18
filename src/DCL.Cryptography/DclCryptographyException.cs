namespace DCL.Cryptography;

/// <summary>
/// Base type of every exception that the DCL cryptography library throws for malformed or invalid data.
/// Messages carry codes, paths and offsets only; they never contain seed, parameter, key or plaintext bytes.
/// Programming errors use the standard argument exceptions instead.
/// </summary>
public abstract class DclCryptographyException : Exception
{
    /// <summary>Initializes the exception with a fixed message.</summary>
    /// <param name="message">The message. It must not contain seed, parameter, key or plaintext bytes.</param>
    protected DclCryptographyException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes the exception with a fixed message and an inner exception.</summary>
    /// <param name="message">The message. It must not contain seed, parameter, key or plaintext bytes.</param>
    /// <param name="inner">The exception that caused this one, if any.</param>
    protected DclCryptographyException(string message, Exception? inner)
        : base(message, inner)
    {
    }
}
