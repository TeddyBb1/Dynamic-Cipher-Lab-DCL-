using System.Collections.Immutable;

namespace DCL.Cryptography.Validation;

/// <summary>The outcome of validating a profile: the complete list of errors, in a fixed order. There are no warnings.</summary>
public sealed class ProfileValidationResult
{
    internal ProfileValidationResult(ImmutableArray<ProfileValidationError> errors)
    {
        Errors = errors;
    }

    /// <summary>Gets the shared result that has no errors.</summary>
    public static ProfileValidationResult Valid { get; } = new(ImmutableArray<ProfileValidationError>.Empty);

    /// <summary>Gets a value indicating whether the profile satisfies every rule.</summary>
    public bool IsValid => Errors.IsEmpty;

    /// <summary>Gets the errors in validation order.</summary>
    public ImmutableArray<ProfileValidationError> Errors { get; }

    /// <summary>Throws <see cref="InvalidProfileException"/> if the result contains errors.</summary>
    /// <exception cref="InvalidProfileException">The profile is invalid.</exception>
    public void ThrowIfInvalid()
    {
        if (!IsValid)
        {
            throw new InvalidProfileException(this);
        }
    }
}
