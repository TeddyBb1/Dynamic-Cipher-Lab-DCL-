namespace DCL.Cryptography.Validation;

/// <summary>Machine-readable reason for a profile validation error. Values are append-only.</summary>
public enum ProfileValidationErrorCode
{
    /// <summary>The number of rounds is outside 1..32.</summary>
    RoundCountOutOfRange = 1,

    /// <summary>The number of transformations in a round is outside 1..8.</summary>
    TransformationCountOutOfRange = 2,

    /// <summary>The transformation type is not part of the catalogue.</summary>
    UnknownTransformationType = 3,

    /// <summary>The parameter length differs from the catalogue length of the type.</summary>
    InvalidParameterLength = 4,

    /// <summary>A substitution or permutation table is not a bijection on its index set.</summary>
    NotAPermutation = 5,

    /// <summary>The transformation is the identity and therefore does nothing.</summary>
    IdentityTransformation = 6,

    /// <summary>A rotation amount is greater than 31.</summary>
    RotationOutOfRange = 7,

    /// <summary>The GF(2^8) matrix is singular.</summary>
    MatrixNotInvertible = 8,

    /// <summary>The profile contains no key-mixing step.</summary>
    MissingKeyMixing = 9,

    /// <summary>The seed length does not match the generator version.</summary>
    InvalidSeedLength = 10,

    /// <summary>The generator version is not listed in <see cref="Domain.ProfileLimits.SupportedGeneratorVersions"/>.</summary>
    UnsupportedGeneratorVersion = 11,
}
