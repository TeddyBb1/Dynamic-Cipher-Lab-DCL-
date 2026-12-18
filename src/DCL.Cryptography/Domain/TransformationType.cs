namespace DCL.Cryptography.Domain;

/// <summary>
/// The closed catalogue of transformation kinds (catalogue v1). Codes are append-only and are never reused or renumbered.
/// State bytes are <c>s[0..15]</c>; column or word <c>c</c> is <c>s[4c..4c+3]</c>, and words are little-endian.
/// </summary>
public enum TransformationType : byte
{
    /// <summary>Never valid; the default value of an uninitialised code.</summary>
    Unspecified = 0,

    /// <summary>Byte substitution with a 256-byte table <c>P</c>: <c>s[i] = P[s[i]]</c>. <c>P</c> must be a non-identity permutation of 0..255.</summary>
    SubstituteBytes = 1,

    /// <summary>Byte permutation with a 16-byte table <c>p</c>: <c>out[i] = in[p[i]]</c>. <c>p</c> must be a non-identity permutation of 0..15.</summary>
    PermuteBytes = 2,

    /// <summary>Left rotation of each little-endian 32-bit word <c>w</c> by <c>r[w]</c> bits (4 parameters, each 0..31, not all zero).</summary>
    RotateWords32 = 3,

    /// <summary>
    /// Multiplication of each column <c>x</c> by a 4x4 matrix <c>M</c> over GF(2^8) with polynomial 0x11B: <c>x' = M · x</c>.
    /// <c>M</c> has 16 row-major parameters (<c>M[4*row + col]</c>), is invertible and is not the identity.
    /// </summary>
    MixColumnsGf256 = 4,

    /// <summary>
    /// XOR of the state with the subkey <c>K[k]</c>, where <c>k</c> is the 0-based index of this descriptor among all
    /// <see cref="XorRoundKey"/> descriptors in profile order. It has no parameters.
    /// </summary>
    XorRoundKey = 5,
}
