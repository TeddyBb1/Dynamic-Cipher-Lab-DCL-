using System.Security.Cryptography;

namespace DCL.Analysis.Tests;

public class AvalancheTests
{
    [Fact]
    public void Identity_changes_exactly_the_flipped_bit()
    {
        var result = Avalanche.Measure(data => data, [0x00, 0xFF]);

        Assert.Equal(Enumerable.Range(0, 16), result.Samples.Select(s => s.BitPosition));
        Assert.All(result.Samples, s => Assert.Equal(6.25, s.ChangedBitsPercent, 12));
        Assert.Equal(6.25, result.MeanPercent, 12);
    }

    [Fact]
    public void Constant_output_has_no_avalanche() =>
        Assert.Equal(0.0, Avalanche.Measure(_ => [1, 2, 3], [9]).MaxPercent);

    [Fact]
    public void Aes_block_changes_about_half_of_the_bits()
    {
        // Fixed key and single block: a standard primitive used as reference, fully reproducible.
        using var aes = Aes.Create();
        aes.Key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        var result = Avalanche.Measure(
            block => aes.EncryptEcb(block, PaddingMode.None), new byte[16]);

        Assert.Equal(128, result.Samples.Count);
        Assert.InRange(result.MeanPercent, 48.0, 52.0);
    }

    [Fact]
    public void Only_selected_bits_are_flipped_least_significant_first()
    {
        var inputs = new List<byte[]>();
        var result = Avalanche.Measure(
            data => { inputs.Add((byte[])data.Clone()); return data; }, [0, 0], [0, 15]);

        Assert.Equal([0, 15], result.Samples.Select(s => s.BitPosition));
        Assert.Equal([0x01, 0x00], inputs[^2]);
        Assert.Equal([0x00, 0x80], inputs[^1]);
    }

    [Fact]
    public void In_place_encryption_with_a_reused_buffer_is_measured_correctly()
    {
        byte[] input = [1, 2];
        var shared = new byte[2];

        var result = Avalanche.Measure(data =>
        {
            data[0] ^= 0x5A;
            data.CopyTo(shared, 0);
            return shared;
        }, input);

        Assert.Equal(6.25, result.MinPercent, 12);
        Assert.Equal([1, 2], input);
    }

    [Fact]
    public void Non_deterministic_encryption_is_rejected()
    {
        byte counter = 0;
        Assert.Throws<InvalidOperationException>(() => Avalanche.Measure(_ => [counter++], [1]));
    }

    [Fact]
    public void Output_length_that_depends_on_the_input_is_rejected() =>
        Assert.Throws<ArgumentException>(() => Avalanche.Measure(data => new byte[data[0] + 1], [0]));

    [Fact]
    public void Empty_input_is_rejected() =>
        Assert.Throws<ArgumentException>(() => Avalanche.Measure(data => data, []));

    [Theory]
    [InlineData(-1)]
    [InlineData(8)]
    public void Bit_outside_the_input_is_rejected(int position) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Avalanche.Measure(data => data, [0], [position]));

    [Fact]
    public void Empty_bit_selection_is_rejected() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Avalanche.Measure(data => data, [0], []));
}
