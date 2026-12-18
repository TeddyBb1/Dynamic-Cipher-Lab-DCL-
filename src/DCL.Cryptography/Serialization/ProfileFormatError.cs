namespace DCL.Cryptography.Serialization;

/// <summary>Reason why encoded profile bytes are malformed. Values are append-only.</summary>
public enum ProfileFormatError
{
    /// <summary>The input is longer than <see cref="CanonicalProfileFormat.MaxEncodedBytes"/>.</summary>
    InputTooLarge = 1,

    /// <summary>The input ends before a field is complete.</summary>
    Truncated = 2,

    /// <summary>The first four bytes are not <c>DCLP</c>.</summary>
    InvalidMagic = 3,

    /// <summary>The format version is not supported.</summary>
    UnsupportedFormatVersion = 4,

    /// <summary>The seed length is neither 0 nor 32.</summary>
    InvalidSeedLength = 5,

    /// <summary>The round count is outside 1..32.</summary>
    RoundCountOutOfRange = 6,

    /// <summary>A transformation count is outside 1..8.</summary>
    TransformationCountOutOfRange = 7,

    /// <summary>A parameter length is greater than 256.</summary>
    ParameterLengthOutOfRange = 8,

    /// <summary>Bytes remain after the last round.</summary>
    TrailingData = 9,
}
