using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// The provisional M07 envelope (magic <c>DCLX</c>; AEAD_SPECIFICATION.md). Confidentiality and integrity come only from the standard AEAD
/// (AES-256-GCM or ChaCha20-Poly1305). The experimental DCL-128 inner layer of mode 2 adds no security and is not claimed to. This is
/// not the final <c>.dcl</c> container. Encryption and decryption are in-memory and all-or-nothing; the master key must be exactly 32 uniformly random bytes.
/// </summary>
public static class DclEnvelope
{
    /// <summary>Encrypts <paramref name="plaintext"/> (0 to 64 MiB) under <paramref name="masterKey"/> into <c>header || ciphertext || tag</c> (<c>106 + P</c> bytes).</summary>
    /// <param name="masterKey">Exactly 32 bytes. Never copied to the heap and never stored.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="options">The mode and algorithm; <see langword="null"/> selects <see cref="EncryptionOptions.Default"/>.</param>
    /// <param name="cancellationToken">Checked every 4,096 blocks in mode 2.</param>
    /// <returns>The envelope.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The plaintext exceeds 64 MiB.</exception>
    /// <exception cref="PlatformNotSupportedException">The algorithm is not supported on this platform (no fallback).</exception>
    /// <exception cref="OperationCanceledException">Cancelled; no output.</exception>
    /// <exception cref="InvalidOperationException">The inner layer failed (constant message).</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, EncryptionOptions? options = null, CancellationToken cancellationToken = default) =>
        EnvelopeCore.Encrypt(EnvelopeContext.Production, masterKey, plaintext, options ?? EncryptionOptions.Default, null, cancellationToken);

    /// <summary>Authenticates and decrypts an envelope. The caller owns and should zero the returned plaintext.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="envelope">The envelope.</param>
    /// <param name="policy">The policy; <see langword="null"/> selects <see cref="DecryptionPolicy.Default"/>.</param>
    /// <param name="cancellationToken">Checked every 4,096 blocks in mode 2.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    /// <exception cref="EnvelopeFormatException">Public structure or policy rejected, before any key use.</exception>
    /// <exception cref="DecryptionFailedException">Anything after key use (constant message).</exception>
    /// <exception cref="PlatformNotSupportedException">The algorithm is not supported on this platform.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> envelope, DecryptionPolicy? policy = null, CancellationToken cancellationToken = default) =>
        EnvelopeCore.Decrypt(EnvelopeContext.Production, masterKey, envelope, policy ?? DecryptionPolicy.Default, cancellationToken);

    /// <summary>Runs the parse, the policy check and the AEAD verification only; never the DCL steps.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="envelope">The envelope.</param>
    /// <param name="policy">The policy; <see langword="null"/> selects <see cref="DecryptionPolicy.Default"/>.</param>
    /// <returns><see langword="true"/> if the tag is valid.</returns>
    /// <exception cref="EnvelopeFormatException">Public structure or policy rejected.</exception>
    public static bool VerifyAuthentication(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> envelope, DecryptionPolicy? policy = null) =>
        EnvelopeCore.Verify(EnvelopeContext.Production, masterKey, envelope, policy ?? DecryptionPolicy.Default);

    /// <summary>Generates a fresh public V4 profile (<see cref="CipherProfileGeneratorV4.GenerateFresh()"/>). A profile is public data, not a secret.</summary>
    /// <returns>The profile.</returns>
    public static CipherProfile GenerateProfile() => CipherProfileGeneratorV4.GenerateFresh();

    /// <summary>Test seam: encryption with a fixed salt, nonce and seed (reproducible envelopes for known-answer tests). Never public.</summary>
    internal static byte[] EncryptDeterministic(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, DclMode mode, AeadAlgorithm algorithm, byte[] salt, byte[] nonce, byte[]? seed)
    {
        var context = new EnvelopeContext { FixedSalt = salt, FixedNonce = nonce };
        return EnvelopeCore.Encrypt(context, masterKey, plaintext, new EncryptionOptions(mode, algorithm), seed, CancellationToken.None);
    }
}
