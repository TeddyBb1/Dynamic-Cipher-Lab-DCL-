namespace DCL.Cryptography.Generation;

/// <summary>Thrown when the deterministic generator exhausts one of its fixed bounds. The message carries the reason only, never seed or parameter bytes.</summary>
public sealed class ProfileGenerationException : DclCryptographyException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="failure">The reason.</param>
    public ProfileGenerationException(ProfileGenerationFailure failure)
        : base($"Profile generation failed: {failure}.")
    {
        Failure = failure;
    }

    /// <summary>Gets the reason.</summary>
    public ProfileGenerationFailure Failure { get; }
}
