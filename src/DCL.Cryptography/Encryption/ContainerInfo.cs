using System.Collections.Immutable;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// The public header fields of a structurally valid container, read without a key by <see cref="DclContainer.ReadHeader"/>.
/// <b>These values are not authenticated</b>: anyone can write such a header. They become trustworthy only for a container that
/// <see cref="DclContainer.VerifyAuthentication"/> or <see cref="DclContainer.Decrypt"/> accepted under the owner's key.
/// </summary>
public sealed class ContainerInfo
{
    internal ContainerInfo(ContainerHeader header, ReadOnlySpan<byte> bytes)
    {
        Mode = header.Mode;
        Algorithm = header.Algorithm;
        GeneratorVersion = header.GeneratorVersion;
        PayloadLength = header.PayloadLength;
        Salt = [.. bytes.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength)];
        Nonce = [.. bytes.Slice(ContainerHeader.NonceOffset, ContainerHeader.NonceLength)];
        Seed = [.. bytes.Slice(ContainerHeader.SeedOffset, ContainerHeader.SeedLength)];
    }

    /// <summary>Gets the processing mode.</summary>
    public DclMode Mode { get; }

    /// <summary>Gets the AEAD algorithm.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>Gets the profile generator version (0 in mode 1).</summary>
    public int GeneratorVersion { get; }

    /// <summary>Gets the ciphertext length in bytes.</summary>
    public int PayloadLength { get; }

    /// <summary>Gets the 32-byte key derivation salt.</summary>
    public ImmutableArray<byte> Salt { get; }

    /// <summary>Gets the 12-byte AEAD nonce.</summary>
    public ImmutableArray<byte> Nonce { get; }

    /// <summary>Gets the 32-byte public profile seed (all zero in mode 1).</summary>
    public ImmutableArray<byte> Seed { get; }
}
