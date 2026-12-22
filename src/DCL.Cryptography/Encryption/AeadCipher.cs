using System.Security.Cryptography;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// Thin wrappers over <see cref="AesGcm"/> and <see cref="ChaCha20Poly1305"/> with an explicit 16-byte tag. No fallback, no algorithm switch:
/// an unsupported algorithm throws <see cref="PlatformNotSupportedException"/>. The instance is disposed in every case; the key stays in the caller's buffer.
/// </summary>
internal static class AeadCipher
{
    public const int KeyLength = 32;
    public const int NonceLength = 12;
    public const int TagLength = 16;

    public static bool IsSupported(AeadAlgorithm algorithm) => algorithm switch
    {
        AeadAlgorithm.Aes256Gcm => AesGcm.IsSupported,
        AeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305.IsSupported,
        _ => false,
    };

    /// <summary>Encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> and writes the tag.</summary>
    public static void Seal(AeadAlgorithm algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> aad)
    {
        RequireShapes(key, nonce, tag.Length);
        switch (algorithm)
        {
            case AeadAlgorithm.Aes256Gcm when AesGcm.IsSupported:
                using (var aes = new AesGcm(key, TagLength))
                {
                    aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                }

                break;
            case AeadAlgorithm.ChaCha20Poly1305 when ChaCha20Poly1305.IsSupported:
                using (var chacha = new ChaCha20Poly1305(key))
                {
                    chacha.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                }

                break;
            default:
                throw new PlatformNotSupportedException("The requested AEAD algorithm is not supported on this platform.");
        }
    }

    /// <summary>Verifies the tag and decrypts. Returns <see langword="false"/> on a tag mismatch (the plaintext span is zeroed); any other failure zeroes the plaintext span and propagates.</summary>
    public static bool Open(AeadAlgorithm algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        RequireShapes(key, nonce, tag.Length);
        try
        {
            switch (algorithm)
            {
                case AeadAlgorithm.Aes256Gcm when AesGcm.IsSupported:
                    using (var aes = new AesGcm(key, TagLength))
                    {
                        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                    }

                    return true;
                case AeadAlgorithm.ChaCha20Poly1305 when ChaCha20Poly1305.IsSupported:
                    using (var chacha = new ChaCha20Poly1305(key))
                    {
                        chacha.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                    }

                    return true;
                default:
                    throw new PlatformNotSupportedException("The requested AEAD algorithm is not supported on this platform.");
            }
        }
        catch (AuthenticationTagMismatchException)
        {
            // Only the tag mismatch is an authentication failure (the BCL distinguishes it since .NET 8).
            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }
        catch
        {
            // Any other failure (platform fault, argument error) is not "the tag is wrong": zero the output and let it surface.
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static void RequireShapes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int tagLength)
    {
        if (key.Length != KeyLength)
        {
            throw new ArgumentException($"The AEAD key must have {KeyLength} bytes; found {key.Length}.", nameof(key));
        }

        if (nonce.Length != NonceLength)
        {
            throw new ArgumentException($"The nonce must have {NonceLength} bytes; found {nonce.Length}.", nameof(nonce));
        }

        if (tagLength != TagLength)
        {
            throw new ArgumentException($"The tag must have {TagLength} bytes; found {tagLength}.", nameof(tagLength));
        }
    }
}
