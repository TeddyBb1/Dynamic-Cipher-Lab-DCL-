using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>Argument checks shared by the transformation implementations. Messages never contain parameter bytes.</summary>
internal static class TransformationGuard
{
    /// <summary>Throws <see cref="ArgumentException"/> unless <paramref name="state"/> has exactly 16 bytes. Never touches the state.</summary>
    internal static void RequireBlock(ReadOnlySpan<byte> state)
    {
        if (state.Length != ProfileLimits.BlockSizeBytes)
        {
            throw new ArgumentException("The state must have exactly 16 bytes.", nameof(state));
        }
    }

    /// <summary>Throws <see cref="ArgumentException"/> unless <paramref name="parameters"/> has the catalogue length of <paramref name="type"/>.</summary>
    internal static void RequireParameterLength(TransformationType type, ReadOnlySpan<byte> parameters, string paramName)
    {
        var expected = TransformationCatalog.GetParameterLength(type);
        if (parameters.Length != expected)
        {
            throw new ArgumentException($"The parameters of {type} must have {expected} bytes; found {parameters.Length}.", paramName);
        }
    }

    /// <summary>Throws <see cref="ArgumentException"/> carrying the validator's code and fixed message if <paramref name="error"/> is not <see langword="null"/>.</summary>
    internal static void RequireNoError(ProfileValidationError? error, string paramName)
    {
        if (error is not null)
        {
            throw new ArgumentException($"{error.Code}: {error.Message}", paramName);
        }
    }
}
