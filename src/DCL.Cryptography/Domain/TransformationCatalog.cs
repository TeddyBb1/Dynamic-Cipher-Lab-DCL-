namespace DCL.Cryptography.Domain;

/// <summary>The single table of facts about the transformation catalogue.</summary>
public static class TransformationCatalog
{
    /// <summary>Returns <see langword="true"/> if <paramref name="type"/> is a defined catalogue code (1..5).</summary>
    /// <param name="type">The type code to test.</param>
    /// <returns><see langword="false"/> for <see cref="TransformationType.Unspecified"/> and for any undefined value.</returns>
    public static bool IsKnown(TransformationType type) => type switch
    {
        TransformationType.SubstituteBytes => true,
        TransformationType.PermuteBytes => true,
        TransformationType.RotateWords32 => true,
        TransformationType.MixColumnsGf256 => true,
        TransformationType.XorRoundKey => true,
        _ => false,
    };

    /// <summary>Returns the exact parameter length, in bytes, of <paramref name="type"/>.</summary>
    /// <param name="type">A known transformation type.</param>
    /// <returns>256, 16, 4, 16 or 0.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="type"/> is not a known type.</exception>
    public static int GetParameterLength(TransformationType type) => type switch
    {
        TransformationType.SubstituteBytes => 256,
        TransformationType.PermuteBytes => 16,
        TransformationType.RotateWords32 => 4,
        TransformationType.MixColumnsGf256 => 16,
        TransformationType.XorRoundKey => 0,
        _ => throw new ArgumentOutOfRangeException(nameof(type), "The transformation type is not part of the catalogue."),
    };
}
