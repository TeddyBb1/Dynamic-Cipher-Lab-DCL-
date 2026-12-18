namespace DCL.Cryptography.Generation;

/// <summary>Unbiased bounded sampling and Fisher-Yates shuffling over an <see cref="IByteSource"/>.</summary>
internal static class BoundedSampler
{
    /// <summary>The maximum number of bytes one <see cref="Sample"/> call may reject.</summary>
    internal const int MaxSampleAttempts = 1_024;

    /// <summary>
    /// Returns a value in <c>0..n-1</c>. With <c>limit = floor(256 / n) * n</c> (integer arithmetic), a byte <c>x &lt; limit</c> is accepted as <c>x mod n</c>;
    /// other bytes are discarded. Each accepted value is equally likely because exactly <c>limit / n</c> byte values map to each result.
    /// </summary>
    /// <param name="source">The byte source.</param>
    /// <param name="n">The range size, 1 to 256.</param>
    internal static int Sample(IByteSource source, int n)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(n, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(n, 256);

        var limit = (256 / n) * n;
        for (var attempt = 0; attempt < MaxSampleAttempts; attempt++)
        {
            int x = source.Next();
            if (x < limit)
            {
                return x % n;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.SamplingExhausted);
    }

    /// <summary>Fisher-Yates: for <c>i</c> from <c>N-1</c> down to 1, <c>j = Sample(i+1)</c> and swap <c>a[i]</c>, <c>a[j]</c>.</summary>
    internal static void Shuffle(IByteSource source, Span<byte> items)
    {
        for (var i = items.Length - 1; i >= 1; i--)
        {
            var j = Sample(source, i + 1);
            (items[i], items[j]) = (items[j], items[i]);
        }
    }
}
