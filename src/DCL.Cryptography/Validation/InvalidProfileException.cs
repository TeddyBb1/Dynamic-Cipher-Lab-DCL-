namespace DCL.Cryptography.Validation;

/// <summary>Thrown when a profile breaks a validation rule at a boundary (serialization, deserialization).</summary>
public sealed class InvalidProfileException : DclCryptographyException
{
    /// <summary>Creates the exception from a result that contains at least one error.</summary>
    /// <param name="validationResult">The failed validation result.</param>
    /// <exception cref="ArgumentNullException"><paramref name="validationResult"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="validationResult"/> has no errors.</exception>
    public InvalidProfileException(ProfileValidationResult validationResult)
        : base(BuildMessage(validationResult))
    {
        ValidationResult = validationResult;
    }

    /// <summary>Gets the validation result that caused the exception.</summary>
    public ProfileValidationResult ValidationResult { get; }

    private static string BuildMessage(ProfileValidationResult validationResult)
    {
        ArgumentNullException.ThrowIfNull(validationResult);
        if (validationResult.IsValid)
        {
            throw new ArgumentException("The validation result must contain at least one error.", nameof(validationResult));
        }

        var first = validationResult.Errors[0];
        return $"Cipher profile is invalid: {validationResult.Errors.Length} error(s); first: {first.Code} at '{first.Path}'.";
    }
}
