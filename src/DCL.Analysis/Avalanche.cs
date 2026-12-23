namespace DCL.Analysis;

/// <summary>Percentage of output bits changed by flipping one input bit.</summary>
public sealed record AvalancheSample(int BitPosition, double ChangedBitsPercent);

/// <summary>Result of an avalanche measurement; about 50% on average is the ideal.</summary>
public sealed record AvalancheResult(IReadOnlyList<AvalancheSample> Samples)
{
    public double MeanPercent => Samples.Average(s => s.ChangedBitsPercent);
    public double MinPercent => Samples.Min(s => s.ChangedBitsPercent);
    public double MaxPercent => Samples.Max(s => s.ChangedBitsPercent);
}

public static class Avalanche
{
    /// <summary>
    /// Flips one input bit at a time and compares each output with the output of the original input.
    /// </summary>
    /// <param name="encrypt">
    /// Encryption function of the varied input only. The caller fixes everything else (seed, nonce, and
    /// key or plaintext), so the same function measures plaintext or key avalanche. Return ciphertext
    /// only: constant container headers would lower the score.
    /// </param>
    /// <param name="input">The bytes whose bits are flipped. Not modified.</param>
    /// <param name="bitPositions">
    /// Bits to flip; bit 0 is the least significant bit of byte 0. Null flips every bit, which costs
    /// 8 encryptions per input byte, so pass a selection for large inputs.
    /// </param>
    /// <exception cref="InvalidOperationException">
    /// Encryption is not deterministic, so the changes could not be attributed to the flipped bit.
    /// </exception>
    public static AvalancheResult Measure(
        Func<byte[], byte[]> encrypt, byte[] input, IEnumerable<int>? bitPositions = null)
    {
        ArgumentNullException.ThrowIfNull(encrypt);
        ArgumentNullException.ThrowIfNull(input);
        if (input.Length == 0)
        {
            throw new ArgumentException("At least one input byte is required.", nameof(input));
        }

        var bitCount = checked(input.Length * 8);
        var positions = (bitPositions ?? Enumerable.Range(0, bitCount)).ToArray();
        if (positions.Length == 0 || positions.Any(p => p < 0 || p >= bitCount))
        {
            throw new ArgumentOutOfRangeException(
                nameof(bitPositions), $"Select at least one bit, each between 0 and {bitCount - 1}.");
        }

        // Copies protect against functions that work in place or reuse their output buffer.
        var baseline = (byte[])encrypt((byte[])input.Clone()).Clone();
        if (!baseline.AsSpan().SequenceEqual(encrypt((byte[])input.Clone())))
        {
            throw new InvalidOperationException(
                "Encryption gave two different results for the same input. Fix the seed, key and nonce.");
        }

        var samples = new AvalancheSample[positions.Length];
        for (var i = 0; i < positions.Length; i++)
        {
            var flipped = (byte[])input.Clone();
            flipped[positions[i] / 8] ^= (byte)(1 << (positions[i] % 8));
            samples[i] = new AvalancheSample(
                positions[i], ByteStatistics.DifferingBitsPercent(baseline, encrypt(flipped)));
        }

        return new AvalancheResult(samples);
    }
}
