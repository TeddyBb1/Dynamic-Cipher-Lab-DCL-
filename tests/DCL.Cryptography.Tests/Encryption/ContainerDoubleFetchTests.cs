#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// M07 security review F1 (double fetch): the header is read once into a private snapshot; salt and seed given to the inner layer after the tag
/// verified must be the authenticated bytes even if the caller's memory changes after <c>AeadCipher.Open</c> returned.
/// </summary>
public sealed class ContainerDoubleFetchTests
{
    /// <summary>Changes the caller's container bytes (salt and seed) at the first inner step, records what it received, then runs the real DCL layer.</summary>
    private sealed class MutatingLayer(byte[] callerContainer) : IInnerLayer
    {
        private readonly DclInnerLayer _real = new(null, null, null);

        public byte[]? ReceivedSalt { get; private set; }

        public byte[]? ReceivedSeed { get; private set; }

        public int GetPayloadLength(int plaintextLength) => _real.GetPayloadLength(plaintextLength);

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("not used");

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
        {
            for (var i = ContainerHeader.SaltOffset; i < ContainerHeader.SeedOffset + ContainerHeader.SeedLength; i++)
            {
                callerContainer[i] ^= 0x5A; // salt, nonce and seed of the caller's buffer change after authentication
            }

            ReceivedSalt = salt.ToArray();
            ReceivedSeed = seed.ToArray();
            return _real.Decrypt(masterKey, salt, seed, payload, plaintext, cancellationToken);
        }
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void Salt_and_seed_used_after_the_tag_are_the_authenticated_bytes_not_a_second_read_of_caller_memory(AeadAlgorithm aead)
    {
        SkipUnlessSupported(aead);
        var plaintext = Rule(100);
        var container = DclContainer.Encrypt(MasterKey, plaintext, new EncryptionOptions(DclMode.DclInsideAead, aead));
        var authenticSalt = container.AsSpan(ContainerHeader.SaltOffset, ContainerHeader.SaltLength).ToArray();
        var authenticSeed = container.AsSpan(ContainerHeader.SeedOffset, ContainerHeader.SeedLength).ToArray();
        var layer = new MutatingLayer(container);

        var result = ContainerCore.Decrypt(new ContainerContext { Layer = layer }, MasterKey, container, DecryptionPolicy.Default, CancellationToken.None);

        Assert.Equal(authenticSalt, layer.ReceivedSalt);
        Assert.Equal(authenticSeed, layer.ReceivedSeed);
        Assert.Equal(plaintext, result);
        Assert.NotEqual(authenticSeed, container.AsSpan(ContainerHeader.SeedOffset, ContainerHeader.SeedLength).ToArray()); // the caller buffer really changed
    }
}
