using System.Security.Cryptography;
using DCL.Cryptography.Encryption;

namespace DCL.Api;

/// <summary>
/// Typed application service over <see cref="DclContainer"/>: the only place the web layer calls the cryptographic library for file operations. It adds no cryptography:
/// encryption, decryption, verification and header parsing are the library's, unchanged. Everything is in memory; nothing is written to disk.
/// </summary>
internal sealed class FileCryptoService
{
    /// <summary>Gets the master key length (32 bytes).</summary>
    public const int KeyLength = ContainerLimits.MasterKeyLength;

    /// <summary>Whether the platform supports an algorithm. There is no fallback: an unsupported algorithm is refused.</summary>
    public static bool IsSupported(AeadAlgorithm algorithm) =>
        algorithm == AeadAlgorithm.Aes256Gcm ? AesGcm.IsSupported : ChaCha20Poly1305.IsSupported;

    /// <summary>A fresh random 32-byte master key. The caller owns and zeroes it.</summary>
    public static byte[] GenerateKey()
    {
        var key = GC.AllocateArray<byte>(KeyLength, pinned: true);
        RandomNumberGenerator.Fill(key);
        return key;
    }

    /// <summary>Encrypts into a new container.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, EncryptionOptions options, CancellationToken cancellationToken)
    {
        if (!IsSupported(options.Algorithm))
        {
            throw new PlatformNotSupportedException();
        }

        return DclContainer.Encrypt(key, plaintext, options, cancellationToken);
    }

    /// <summary>Authenticates and decrypts. Throws <see cref="ContainerFormatException"/> or <see cref="DecryptionFailedException"/>; returns plaintext only after the AEAD tag verified.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> container, CancellationToken cancellationToken)
    {
        RequireSupported(container);
        return DclContainer.Decrypt(key, container, DecryptionPolicy.Default, cancellationToken);
    }

    /// <summary>AEAD verification only; the experimental layer is never run and no plaintext is produced.</summary>
    public static bool Verify(ReadOnlySpan<byte> key, ReadOnlySpan<byte> container)
    {
        RequireSupported(container);
        return DclContainer.VerifyAuthentication(key, container, DecryptionPolicy.Default);
    }

    /// <summary>The public, unauthenticated header.</summary>
    public static ContainerInfo Inspect(ReadOnlySpan<byte> head, long totalLength) => DclContainer.ReadHeader(head, totalLength);

    private static void RequireSupported(ReadOnlySpan<byte> container)
    {
        // The public structure is judged first (format errors), then the platform: the same order as the CLI.
        var header = DclContainer.ReadHeader(container, container.Length);
        if (!IsSupported(header.Algorithm))
        {
            throw new PlatformNotSupportedException();
        }
    }
}
