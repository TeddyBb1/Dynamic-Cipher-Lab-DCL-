using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Serialization;

/// <summary>
/// Constants of the canonical DCLP binary profile encoding. All multi-byte integers are big-endian; there are no optional fields and no padding.
/// Layout: <c>magic(4) | version(1) | generatorVersion(u16) | seedLength(1) | seed | roundCount(1) | { transformationCount(1) | { type(1) | parameterLength(u16) | parameters } }</c>.
/// </summary>
public static class CanonicalProfileFormat
{
    /// <summary>The format version this library reads and writes.</summary>
    public const byte CurrentVersion = 1;

    /// <summary>Size of the fixed header: magic 4, format version 1, generator version 2, seed length 1.</summary>
    public const int FixedHeaderBytes = 8;

    /// <summary>The largest possible encoding, which the profile limits allow. Longer input is rejected before it is read.</summary>
    public const int MaxEncodedBytes = FixedHeaderBytes + ProfileLimits.SeedSizeBytes + 1
        + (ProfileLimits.MaxRounds * (1 + (ProfileLimits.MaxTransformationsPerRound * (3 + ProfileLimits.MaxParameterBytes))));

    /// <summary>Gets the magic bytes, ASCII <c>DCLP</c>.</summary>
    public static ReadOnlySpan<byte> Magic => "DCLP"u8;
}
