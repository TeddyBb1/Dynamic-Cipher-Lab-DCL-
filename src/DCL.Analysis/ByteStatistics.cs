using System.Numerics;

namespace DCL.Analysis;

/// <summary>Descriptive statistics over raw bytes. Good scores do not prove security.</summary>
public static class ByteStatistics
{
    /// <summary>Counts occurrences of each byte value; index = byte value, always 256 entries.</summary>
    public static long[] Histogram(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var counts = new long[256];
        foreach (var value in data)
        {
            counts[value]++;
        }

        return counts;
    }

    /// <summary>
    /// Shannon entropy estimated from byte frequencies, in bits per byte (0 to 8). Empty data gives 0.
    /// Inputs shorter than 256 bytes cannot reach 8, whatever their quality.
    /// </summary>
    public static double ShannonEntropy(byte[] data)
    {
        var counts = Histogram(data);
        var entropy = 0.0;
        foreach (var count in counts)
        {
            if (count > 0)
            {
                var probability = (double)count / data.Length;
                entropy += probability * Math.Log2(1 / probability);
            }
        }

        return entropy;
    }

    /// <summary>Percentage (0 to 100) of bit positions that differ. Two empty arrays give 0.</summary>
    /// <exception cref="ArgumentException">The arrays have different lengths.</exception>
    public static double DifferingBitsPercent(byte[] first, byte[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Length != second.Length)
        {
            throw new ArgumentException(
                $"Both results must have the same length ({first.Length} and {second.Length} bytes given).",
                nameof(second));
        }

        if (first.Length == 0)
        {
            return 0;
        }

        long differing = 0;
        for (var i = 0; i < first.Length; i++)
        {
            differing += BitOperations.PopCount((uint)(first[i] ^ second[i]));
        }

        return 100.0 * differing / (8.0 * first.Length);
    }
}
