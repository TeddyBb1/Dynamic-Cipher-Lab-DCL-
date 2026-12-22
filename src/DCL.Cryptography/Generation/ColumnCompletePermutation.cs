namespace DCL.Cryptography.Generation;

/// <summary>
/// Step B of generator version 4 (GENERATOR_V4_SPECIFICATION.md section 3.1): a byte permutation in which the four bytes of every input column go to four different
/// columns ("column-complete"; the 4x4 column count matrix is all ones). Exactly 24 bounded draws, no rejection. The byte-consumption order is frozen.
/// </summary>
internal static class ColumnCompletePermutation
{
    internal const int Size = 16;

    /// <summary>
    /// Draws the permutation <paramref name="permutation"/> (out[i] = in[p[i]]): first <c>sigma_0..sigma_3</c> (target column of every byte of each input column, forward Fisher-Yates over 4
    /// elements with <c>Sample(4), Sample(3), Sample(2)</c>), then <c>src_0..src_3</c> (the order in which the four input columns fill the slots of each output column, same shuffle).
    /// </summary>
    internal static void Draw(IByteSource source, Span<byte> permutation)
    {
        if (permutation.Length != Size)
        {
            throw new ArgumentException("The destination must have 16 bytes.", nameof(permutation));
        }

        Span<byte> sigma = stackalloc byte[16]; // sigma[4 * c + j] = output column of byte j of input column c
        for (var c = 0; c < 4; c++)
        {
            ShuffleFour(source, sigma.Slice(4 * c, 4));
        }

        Span<byte> src = stackalloc byte[4];
        for (var o = 0; o < 4; o++)
        {
            ShuffleFour(source, src);
            for (var s = 0; s < 4; s++)
            {
                var c = src[s];
                var j = -1;
                for (var k = 0; k < 4; k++)
                {
                    if (sigma[4 * c + k] == o)
                    {
                        j = k;
                    }
                }

                permutation[4 * o + s] = (byte)(4 * c + j);
            }
        }
    }

    /// <summary>Forward Fisher-Yates over [0,1,2,3] with the draws <c>Sample(4), Sample(3), Sample(2)</c>; the result is written to <paramref name="destination"/> (length 4).</summary>
    private static void ShuffleFour(IByteSource source, Span<byte> destination)
    {
        for (var i = 0; i < 4; i++)
        {
            destination[i] = (byte)i;
        }

        for (var i = 0; i < 3; i++)
        {
            var j = i + BoundedSampler.Sample(source, 4 - i);
            (destination[i], destination[j]) = (destination[j], destination[i]);
        }
    }

    /// <summary>True if <paramref name="permutation"/> is a permutation of 0..15 in which the four bytes of every input column land in four different columns.</summary>
    internal static bool IsColumnComplete(ReadOnlySpan<byte> permutation)
    {
        if (permutation.Length != Size)
        {
            return false;
        }

        // Pass 1: it is a permutation of 0..15.
        Span<bool> seen = stackalloc bool[Size];
        seen.Clear();
        foreach (var value in permutation)
        {
            if (value >= Size || seen[value])
            {
                return false;
            }

            seen[value] = true;
        }

        // Pass 2: count matrix N[input column][output column] = 1 everywhere. Output byte i comes from input byte permutation[i] (column permutation[i] / 4) and lies in output column i / 4.
        Span<int> counts = stackalloc int[16];
        counts.Clear();
        for (var i = 0; i < Size; i++)
        {
            counts[4 * (permutation[i] / 4) + i / 4]++;
        }

        foreach (var count in counts)
        {
            if (count != 1)
            {
                return false;
            }
        }

        return true;
    }
}
