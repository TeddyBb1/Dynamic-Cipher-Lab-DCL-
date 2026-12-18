using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>The transformation configurations that run through the main harness. All values are synthetic public test data.</summary>
internal static class Configurations
{
    public static readonly byte[] SyntheticKeyZero = new byte[16];
    public static readonly byte[] SyntheticKeyOnes = Enumerable.Repeat((byte)0xFF, 16).ToArray();
    public static readonly byte[] SyntheticKeyAlternating = Enumerable.Range(0, 16).Select(i => (byte)(i % 2 == 0 ? 0xAA : 0x55)).ToArray();
    public static readonly byte[] SyntheticKeyRandom = Enumerable.Range(0, 16).Select(i => (byte)((i * 37) + 11)).ToArray();

    public static readonly byte[] RowSwapMatrix = [0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0];

    public static readonly byte[] UpperTriangularMatrix = [1, 2, 3, 4, 0, 1, 5, 6, 0, 0, 1, 7, 0, 0, 0, 1];

    public static byte[] SwapTwo()
    {
        var t = TestProfiles.IdentityPermutation(256);
        (t[0], t[255]) = (t[255], t[0]);
        return t;
    }

    public static byte[] Cyclic(int shift) => Enumerable.Range(0, 16).Select(i => (byte)((i + shift) % 16)).ToArray();

    /// <summary>Name and instance of every configuration of the main harness.</summary>
    public static IEnumerable<(string Name, Func<IReversibleTransformation> Create)> All()
    {
        yield return ("Sub/AES", () => new SubstituteBytesTransformation(Oracles.AesSboxLiteral));
        yield return ("Sub/swap-two", () => new SubstituteBytesTransformation(SwapTwo()));
        yield return ("Sub/random-1", () => new SubstituteBytesTransformation(Oracles.RandomPermutation(256, 101)));
        yield return ("Sub/random-2", () => new SubstituteBytesTransformation(Oracles.RandomPermutation(256, 102)));
        yield return ("Perm/reverse", () => new PermuteBytesTransformation(TestProfiles.ReversedPermutation()));
        yield return ("Perm/cyclic-1", () => new PermuteBytesTransformation(Cyclic(1)));
        yield return ("Perm/cyclic-5", () => new PermuteBytesTransformation(Cyclic(5)));
        yield return ("Perm/random-1", () => new PermuteBytesTransformation(Oracles.RandomPermutation(16, 201)));
        yield return ("Perm/random-2", () => new PermuteBytesTransformation(Oracles.RandomPermutation(16, 202)));
        yield return ("Rot/1,2,3,4", () => new RotateWords32Transformation([1, 2, 3, 4]));
        yield return ("Rot/0,0,0,1", () => new RotateWords32Transformation([0, 0, 0, 1]));
        yield return ("Rot/31x4", () => new RotateWords32Transformation([31, 31, 31, 31]));
        yield return ("Rot/8,16,24,0", () => new RotateWords32Transformation([8, 16, 24, 0]));
        yield return ("Mix/AES", () => new MixColumnsGf256Transformation(TestProfiles.AesMixColumns));
        yield return ("Mix/AES-inverse", () => new MixColumnsGf256Transformation(TestProfiles.AesInvMixColumns));
        yield return ("Mix/row-swap", () => new MixColumnsGf256Transformation(RowSwapMatrix));
        yield return ("Mix/upper-triangular", () => new MixColumnsGf256Transformation(UpperTriangularMatrix));
        yield return ("Mix/random", () => new MixColumnsGf256Transformation(Oracles.RandomInvertibleMatrix(301)));
        yield return ("Xor/zero", () => new XorRoundKeyTransformation(SyntheticKeyZero));
        yield return ("Xor/ones", () => new XorRoundKeyTransformation(SyntheticKeyOnes));
        yield return ("Xor/alternating", () => new XorRoundKeyTransformation(SyntheticKeyAlternating));
        yield return ("Xor/random", () => new XorRoundKeyTransformation(SyntheticKeyRandom));
    }

    public static IEnumerable<object[]> Names() => All().Select(c => new object[] { c.Name });

    public static IReversibleTransformation Create(string name) => All().Single(c => c.Name == name).Create();
}
