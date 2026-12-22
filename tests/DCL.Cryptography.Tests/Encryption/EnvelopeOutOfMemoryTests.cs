#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>M07 security review F3 / erratum E9: an OutOfMemoryException is never translated into a decryption or inner-layer failure.</summary>
public sealed class EnvelopeOutOfMemoryTests
{
    private sealed class OomLayer(bool inLength, bool inEncrypt, bool inDecrypt) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => inLength ? throw new OutOfMemoryException() : plaintextLength;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
        {
            if (inEncrypt)
            {
                throw new OutOfMemoryException();
            }

            seed.Clear();
            plaintext.CopyTo(payload);
        }

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken) =>
            inDecrypt ? throw new OutOfMemoryException() : IdentityInnerLayer.Instance.Decrypt(masterKey, salt, seed, payload, plaintext, cancellationToken);
    }

    [Fact]
    public void OutOfMemory_in_GetPayloadLength_propagates_unchanged()
    {
        var ctx = new EnvelopeContext { Layer = new OomLayer(true, false, false) };
        Assert.Throws<OutOfMemoryException>(() => EnvelopeCore.Encrypt(ctx, MasterKey, Rule(10), EncryptionOptions.Default, null, CancellationToken.None));
    }

    [Fact]
    public void OutOfMemory_in_the_inner_encrypt_propagates_unchanged()
    {
        var ctx = new EnvelopeContext { Layer = new OomLayer(false, true, false) };
        Assert.Throws<OutOfMemoryException>(() => EnvelopeCore.Encrypt(ctx, MasterKey, Rule(10), new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None));
    }

    [Fact]
    public void OutOfMemory_after_authentication_propagates_unchanged_and_is_not_reported_as_a_decryption_failure()
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var envelope = DclEnvelope.Encrypt(MasterKey, Rule(10), new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm));
        var ctx = new EnvelopeContext { Layer = new OomLayer(false, false, true) };
        Assert.Throws<OutOfMemoryException>(() => EnvelopeCore.Decrypt(ctx, MasterKey, envelope, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Equal(Rule(10), EnvelopeCore.Decrypt(new EnvelopeContext { Layer = new OomLayer(false, false, false) }, MasterKey, envelope, DecryptionPolicy.Default, CancellationToken.None));
    }
}
