using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Generation;

/// <summary>Byte sources injected by tests only (the production generator has no such seam beyond the internal interface).</summary>
internal sealed class ListSource(params byte[] bytes) : IByteSource
{
    private int _next;

    public int Consumed => _next;

    public int BlocksProduced => 0;

    public long BytesConsumed => _next;

    public byte Next() => _next < bytes.Length ? bytes[_next++] : throw new ProfileGenerationException(ProfileGenerationFailure.ByteStreamExhausted);
}

/// <summary>Repeats a pattern forever and counts the bytes it hands out.</summary>
internal sealed class CyclicSource(byte[] pattern) : IByteSource
{
    public long Consumed { get; private set; }

    public int BlocksProduced => 0;

    public long BytesConsumed => Consumed;

    public byte Next() => pattern[(int)(Consumed++ % pattern.Length)];
}

internal static class Scripts
{
    /// <summary>Bytes that make Fisher-Yates over n items pick j = <paramref name="chooser"/>(i) at every step (valid because j &lt; i + 1 &lt;= limit).</summary>
    public static byte[] ShuffleBytes(int n, Func<int, int> chooser) =>
        Enumerable.Range(1, n - 1).Reverse().Select(i => (byte)chooser(i)).ToArray();

    /// <summary>Bytes of a shuffle that leaves the ascending array unchanged (j = i), so the candidate is the identity.</summary>
    public static byte[] IdentityShuffle(int n) => ShuffleBytes(n, i => i);

    /// <summary>Bytes of a shuffle with j = 0 at every step (a fixed non-identity permutation).</summary>
    public static byte[] ZeroShuffle(int n) => ShuffleBytes(n, _ => 0);

    public static byte[] ExpectedZeroShuffle(int n)
    {
        var a = Enumerable.Range(0, n).Select(i => (byte)i).ToArray();
        for (var i = n - 1; i >= 1; i--)
        {
            (a[i], a[0]) = (a[0], a[i]);
        }

        return a;
    }

    public static readonly byte[] InvertibleMatrix = [2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2];

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();
}
