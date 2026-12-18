using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Tests;

/// <summary>Builders for sample profiles. All values are synthetic public test data.</summary>
internal static class TestProfiles
{
    public static readonly byte[] AesMixColumns =
    [
        0x02, 0x03, 0x01, 0x01,
        0x01, 0x02, 0x03, 0x01,
        0x01, 0x01, 0x02, 0x03,
        0x03, 0x01, 0x01, 0x02,
    ];

    public static readonly byte[] AesInvMixColumns =
    [
        0x0E, 0x0B, 0x0D, 0x09,
        0x09, 0x0E, 0x0B, 0x0D,
        0x0D, 0x09, 0x0E, 0x0B,
        0x0B, 0x0D, 0x09, 0x0E,
    ];

    public static byte[] IdentityMatrix() =>
    [
        1, 0, 0, 0,
        0, 1, 0, 0,
        0, 0, 1, 0,
        0, 0, 0, 1,
    ];

    public static byte[] IdentityPermutation(int length) => Enumerable.Range(0, length).Select(i => (byte)i).ToArray();

    public static byte[] ReversedPermutation() => Enumerable.Range(0, 16).Select(i => (byte)(15 - i)).ToArray();

    /// <summary>The AES S-box (FIPS-197 figure 7), generated from its definition: GF inverse followed by the affine map.</summary>
    public static byte[] AesSbox()
    {
        var sbox = new byte[256];
        for (var i = 0; i < 256; i++)
        {
            var inv = i == 0 ? (byte)0 : global::DCL.Cryptography.Mathematics.Gf256.Inverse((byte)i);
            var x = (int)inv;
            var result = x ^ RotateLeft8(x, 1) ^ RotateLeft8(x, 2) ^ RotateLeft8(x, 3) ^ RotateLeft8(x, 4) ^ 0x63;
            sbox[i] = (byte)result;
        }

        return sbox;
    }

    private static int RotateLeft8(int value, int count) => ((value << count) | (value >> (8 - count))) & 0xFF;

    public static TransformationDescriptor Xor() => new(TransformationType.XorRoundKey, []);

    public static TransformationDescriptor Rotate(params byte[] amounts) => new(TransformationType.RotateWords32, amounts);

    public static TransformationDescriptor Substitute(byte[] table) => new(TransformationType.SubstituteBytes, table);

    public static TransformationDescriptor Permute(byte[] table) => new(TransformationType.PermuteBytes, table);

    public static TransformationDescriptor Mix(byte[] matrix) => new(TransformationType.MixColumnsGf256, matrix);

    public static RoundDefinition Round(params TransformationDescriptor[] items) => new(items);

    /// <summary>Manual profile with one round that only mixes in a key: the smallest valid profile.</summary>
    public static CipherProfile MinimalValid() => new(0, [], Round(Xor()));

    /// <summary>Manual profile using all five transformation types.</summary>
    public static CipherProfile FullValid() => new(
        0,
        [],
        Round(Substitute(AesSbox()), Permute(ReversedPermutation()), Rotate(1, 2, 3, 4)),
        Round(Mix(AesMixColumns), Xor()));

    public static byte[] Seed(byte start = 0) => Enumerable.Range(0, ProfileLimits.SeedSizeBytes).Select(i => (byte)(start + i)).ToArray();

    /// <summary>The second golden profile: AES S-box, AES MixColumns, a non-identity permutation, seed 00..1F, generator version 1.</summary>
    public static CipherProfile SeededGolden() => new(
        1,
        Seed(),
        Round(Substitute(AesSbox()), Permute(ReversedPermutation())),
        Round(Mix(AesMixColumns), Rotate(7, 8, 9, 10), Xor()));

    /// <summary>The golden profile of the specification: generator 0, no seed, one round [XorRoundKey, RotateWords32(1,2,3,4)].</summary>
    public static CipherProfile Golden1() => new(0, [], Round(Xor(), Rotate(1, 2, 3, 4)));

    /// <summary>32 rounds of 8 valid transformations (the largest valid profile, with a seed).</summary>
    public static CipherProfile Largest()
    {
        var sbox = AesSbox();
        var rounds = new RoundDefinition[ProfileLimits.MaxRounds];
        for (var i = 0; i < rounds.Length; i++)
        {
            var items = new TransformationDescriptor[ProfileLimits.MaxTransformationsPerRound];
            for (var j = 0; j < items.Length; j++)
            {
                items[j] = j == 0 && i == 0 ? Xor() : Substitute(sbox);
            }

            rounds[i] = new RoundDefinition(items);
        }

        return new CipherProfile(1, Seed(), rounds);
    }
}
