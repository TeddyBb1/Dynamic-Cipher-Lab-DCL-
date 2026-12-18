using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Tests.Domain;

public sealed class TransformationCatalogTests
{
    [Theory]
    [InlineData((byte)1)]
    [InlineData((byte)2)]
    [InlineData((byte)3)]
    [InlineData((byte)4)]
    [InlineData((byte)5)]
    public void IsKnown_is_true_for_catalogue_codes(byte code)
    {
        Assert.True(TransformationCatalog.IsKnown((TransformationType)code));
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)6)]
    [InlineData((byte)255)]
    public void IsKnown_is_false_for_unspecified_and_undefined_codes(byte code)
    {
        Assert.False(TransformationCatalog.IsKnown((TransformationType)code));
    }

    [Theory]
    [InlineData(TransformationType.SubstituteBytes, 256)]
    [InlineData(TransformationType.PermuteBytes, 16)]
    [InlineData(TransformationType.RotateWords32, 4)]
    [InlineData(TransformationType.MixColumnsGf256, 16)]
    [InlineData(TransformationType.XorRoundKey, 0)]
    public void GetParameterLength_returns_the_catalogue_length(TransformationType type, int expected)
    {
        Assert.Equal(expected, TransformationCatalog.GetParameterLength(type));
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)6)]
    [InlineData((byte)255)]
    public void GetParameterLength_throws_for_unknown_types(byte code)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TransformationCatalog.GetParameterLength((TransformationType)code));
    }

    [Fact]
    public void Type_codes_are_frozen()
    {
        Assert.Equal(0, (byte)TransformationType.Unspecified);
        Assert.Equal(1, (byte)TransformationType.SubstituteBytes);
        Assert.Equal(2, (byte)TransformationType.PermuteBytes);
        Assert.Equal(3, (byte)TransformationType.RotateWords32);
        Assert.Equal(4, (byte)TransformationType.MixColumnsGf256);
        Assert.Equal(5, (byte)TransformationType.XorRoundKey);
    }
}
