namespace DCL.Analysis.Tests;

public class ByteStatisticsTests
{
    private static byte[] AllByteValues => Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();

    [Theory]
    [InlineData(new byte[] { 7, 7, 7, 7 }, 0.0)]
    [InlineData(new byte[] { 0, 255 }, 1.0)]
    [InlineData(new byte[] { 1, 2, 3, 4 }, 2.0)]
    [InlineData(new byte[] { 0, 0, 0, 1 }, 0.8112781244591328)]
    public void Entropy_matches_known_values(byte[] data, double expected) =>
        Assert.Equal(expected, ByteStatistics.ShannonEntropy(data), 12);

    [Fact]
    public void Entropy_of_uniform_bytes_is_eight() =>
        Assert.Equal(8.0, ByteStatistics.ShannonEntropy(AllByteValues), 12);

    [Fact]
    public void Entropy_of_empty_data_is_zero() =>
        Assert.Equal(0.0, ByteStatistics.ShannonEntropy([]));

    [Fact]
    public void Histogram_counts_each_value_including_the_extremes()
    {
        var histogram = ByteStatistics.Histogram([0, 65, 65, 255, 255, 255]);

        Assert.Equal(256, histogram.Length);
        Assert.Equal(1, histogram[0]);
        Assert.Equal(2, histogram[65]);
        Assert.Equal(3, histogram[255]);
        Assert.Equal(6, histogram.Sum());
    }

    [Fact]
    public void Histogram_of_empty_data_has_256_zeros() =>
        Assert.Equal(new long[256], ByteStatistics.Histogram([]));

    [Theory]
    [InlineData(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }, 0.0)]
    [InlineData(new byte[] { 0x00 }, new byte[] { 0x01 }, 12.5)]
    [InlineData(new byte[] { 0x00, 0x00 }, new byte[] { 0xFF, 0x00 }, 50.0)]
    [InlineData(new byte[] { 0xAA }, new byte[] { 0x55 }, 100.0)]
    [InlineData(new byte[0], new byte[0], 0.0)]
    public void Differing_bits_match_known_values(byte[] first, byte[] second, double expected) =>
        Assert.Equal(expected, ByteStatistics.DifferingBitsPercent(first, second), 12);

    [Theory]
    [InlineData(new byte[] { 1, 2 }, new byte[] { 1 })]
    [InlineData(new byte[0], new byte[] { 1 })]
    public void Differing_bits_reject_different_lengths(byte[] first, byte[] second)
    {
        Assert.Throws<ArgumentException>(() => ByteStatistics.DifferingBitsPercent(first, second));
        Assert.Throws<ArgumentException>(() => ByteStatistics.DifferingBitsPercent(second, first));
    }

    [Fact]
    public void Null_data_is_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => ByteStatistics.Histogram(null!));
        Assert.Throws<ArgumentNullException>(() => ByteStatistics.ShannonEntropy(null!));
        Assert.Throws<ArgumentNullException>(() => ByteStatistics.DifferingBitsPercent(null!, []));
        Assert.Throws<ArgumentNullException>(() => ByteStatistics.DifferingBitsPercent([], null!));
    }
}
