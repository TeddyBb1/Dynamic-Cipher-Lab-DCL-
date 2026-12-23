using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// Writer and reader of the <c>.dcl</c> container, format version 1 (DCL_CONTAINER_SPECIFICATION.md). Confidentiality and integrity come only from the standard AEAD
/// (AES-256-GCM or ChaCha20-Poly1305). The experimental DCL-128 inner layer of mode 2 adds no security and is not claimed to; mode 1
/// (standard AEAD only) is the default. Encryption and decryption are in-memory and all-or-nothing; the master key must be exactly 32 uniformly random bytes.
/// </summary>
public static class DclContainer
{
    /// <summary>Encrypts <paramref name="plaintext"/> (0 to 64 MiB) under <paramref name="masterKey"/> into <c>header || ciphertext || tag</c> (<c>112 + P</c> bytes).</summary>
    /// <param name="masterKey">Exactly 32 bytes. Never copied to the heap and never stored.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="options">The mode and algorithm; <see langword="null"/> selects <see cref="EncryptionOptions.Default"/>.</param>
    /// <param name="cancellationToken">Checked every 4,096 blocks in mode 2.</param>
    /// <returns>The container.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The plaintext exceeds 64 MiB.</exception>
    /// <exception cref="PlatformNotSupportedException">The algorithm is not supported on this platform (no fallback).</exception>
    /// <exception cref="OperationCanceledException">Cancelled; no output.</exception>
    /// <exception cref="InvalidOperationException">The inner layer failed (constant message).</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, EncryptionOptions? options = null, CancellationToken cancellationToken = default) =>
        ContainerCore.Encrypt(ContainerContext.Production, masterKey, plaintext, options ?? EncryptionOptions.Default, null, cancellationToken);

    /// <summary>Authenticates and decrypts a container. The caller owns and should zero the returned plaintext.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="container">The container.</param>
    /// <param name="policy">The policy; <see langword="null"/> selects <see cref="DecryptionPolicy.Default"/>.</param>
    /// <param name="cancellationToken">Checked every 4,096 blocks in mode 2.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="ArgumentException">The key is not 32 bytes.</exception>
    /// <exception cref="ContainerFormatException">Public structure or policy rejected, before any key use.</exception>
    /// <exception cref="DecryptionFailedException">Anything after key use (constant message).</exception>
    /// <exception cref="PlatformNotSupportedException">The algorithm is not supported on this platform.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> container, DecryptionPolicy? policy = null, CancellationToken cancellationToken = default) =>
        ContainerCore.Decrypt(ContainerContext.Production, masterKey, container, policy ?? DecryptionPolicy.Default, cancellationToken);

    /// <summary>Runs the parse, the policy check and the AEAD verification only; never the DCL steps.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="container">The container.</param>
    /// <param name="policy">The policy; <see langword="null"/> selects <see cref="DecryptionPolicy.Default"/>.</param>
    /// <returns><see langword="true"/> if the tag is valid.</returns>
    /// <exception cref="ContainerFormatException">Public structure or policy rejected.</exception>
    public static bool VerifyAuthentication(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> container, DecryptionPolicy? policy = null) =>
        ContainerCore.Verify(ContainerContext.Production, masterKey, container, policy ?? DecryptionPolicy.Default);

    /// <summary>Reads the public header without a key. The result is <b>not authenticated</b> (see <see cref="ContainerInfo"/>).</summary>
    /// <param name="header">At least the first 96 bytes of the container (longer input is allowed; only the header is read).</param>
    /// <param name="totalLength">The real total length of the container in bytes.</param>
    /// <returns>The public fields of a structurally valid header.</returns>
    /// <exception cref="ContainerFormatException">The structure is not a canonical version 1 container.</exception>
    public static ContainerInfo ReadHeader(ReadOnlySpan<byte> header, long totalLength)
    {
        Span<byte> snapshot = stackalloc byte[ContainerLimits.HeaderLength]; // one fetch: the checked bytes are the returned bytes
        var available = header[..Math.Min(header.Length, snapshot.Length)];
        available.CopyTo(snapshot);
        return new ContainerInfo(ContainerHeader.Parse(snapshot[..available.Length], totalLength), snapshot);
    }

    /// <summary>Generates a fresh public V4 profile (<see cref="CipherProfileGeneratorV4.GenerateFresh()"/>). A profile is public data, not a secret.</summary>
    /// <returns>The profile.</returns>
    public static CipherProfile GenerateProfile() => CipherProfileGeneratorV4.GenerateFresh();

    /// <summary>Test seam: encryption with a fixed salt, nonce and seed (reproducible containers for known-answer tests). Never public.</summary>
    internal static byte[] EncryptDeterministic(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, DclMode mode, AeadAlgorithm algorithm, byte[] salt, byte[] nonce, byte[]? seed)
    {
        var context = new ContainerContext { FixedSalt = salt, FixedNonce = nonce };
        return ContainerCore.Encrypt(context, masterKey, plaintext, new EncryptionOptions(mode, algorithm), seed, CancellationToken.None);
    }
}
