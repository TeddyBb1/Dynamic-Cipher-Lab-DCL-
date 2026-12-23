using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>Synthetic keys, plaintexts and spies for the M07 tests. Test material only.</summary>
internal static class EncryptionTestSupport
{
    public static byte[] Seq(int length, int start) => Enumerable.Range(0, length).Select(i => (byte)(start + i)).ToArray();

    /// <summary>The oracle plaintext rule: byte i = i mod 251.</summary>
    public static byte[] Rule(int length) => Enumerable.Range(0, length).Select(i => (byte)(i % 251)).ToArray();

    public static byte[] Random(int length) => System.Security.Cryptography.RandomNumberGenerator.GetBytes(length);

    /// <summary>Whether the platform provides the algorithm (the same probe the library uses).</summary>
    public static bool Supported(AeadAlgorithm algorithm) => AeadCipher.IsSupported(algorithm);

    /// <summary>Skips the calling test when the platform lacks <paramref name="algorithm"/> (the library never falls back, so such a case cannot be exercised).</summary>
    public static void SkipUnlessSupported(AeadAlgorithm algorithm) =>
        Assert.SkipUnless(Supported(algorithm), $"{algorithm} is not supported on this platform.");

    /// <summary>Mode 2 (experimental layer) with AES-256-GCM: the case that exercises every step.</summary>
    public static EncryptionOptions Dcl2 { get; } = new(DclMode.DclInsideAead);

    public static byte[] MasterKey { get; } = Seq(32, 0xA1);

    public static string Outcome(Func<byte[]> action)
    {
        try
        {
            action();
            return "ok";
        }
        catch (ContainerFormatException e)
        {
            return "format:" + e.Reason;
        }
        catch (DecryptionFailedException)
        {
            return "failed";
        }
    }

    public static byte[] Flip(byte[] data, int index, byte mask)
    {
        var copy = (byte[])data.Clone();
        copy[index] ^= mask;
        return copy;
    }

    public static ContainerContext SpyContext(List<string> log, bool useDclLayer = true, byte[]? fixedSeed = null) => new()
    {
        Trace = log.Add,
        Layer = new SpyInnerLayer(useDclLayer ? new DclInnerLayer(fixedSeed, log.Add) : IdentityInnerLayer.Instance, log),
    };
}

/// <summary>An inner layer that records every call and delegates.</summary>
internal sealed class SpyInnerLayer(IInnerLayer inner, List<string> log) : IInnerLayer
{
    public int GetPayloadLength(int plaintextLength)
    {
        log.Add("Inner.GetPayloadLength");
        return inner.GetPayloadLength(plaintextLength);
    }

    public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
    {
        log.Add("Inner.Encrypt");
        inner.Encrypt(masterKey, salt, plaintext, seed, payload, cancellationToken);
    }

    public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
    {
        log.Add("Inner.Decrypt");
        return inner.Decrypt(masterKey, salt, seed, payload, plaintext, cancellationToken);
    }
}
