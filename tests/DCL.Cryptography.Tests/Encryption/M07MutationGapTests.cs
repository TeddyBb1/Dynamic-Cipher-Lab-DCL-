#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>Tests added after the final M07 mutation run (survivors N03 and F103; E30 is equivalent).</summary>
public sealed class M07MutationGapTests
{
    /// <summary>An inner layer that cancels the caller's token and then fails with an exception that is NOT a cancellation.</summary>
    private sealed class CancelThenFailLayer(CancellationTokenSource source) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => plaintextLength;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("not used");

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
        {
            source.Cancel();
            throw new InvalidOperationException("inner failure after the caller cancelled");
        }
    }

    /// <summary>N03: a non-cancellation exception stays the constant decryption failure even when the caller's token is cancelled meanwhile (E6).</summary>
    [Fact]
    public void A_non_cancellation_inner_failure_after_the_caller_cancelled_is_still_the_constant_failure()
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var container = DclContainer.Encrypt(MasterKey, Rule(10), new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm));
        using var source = new CancellationTokenSource();
        var ctx = new ContainerContext { Layer = new CancelThenFailLayer(source) };
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(ctx, MasterKey, container, DecryptionPolicy.Default, source.Token));
    }

    /// <summary>The padding check itself rejects an empty and a short buffer (not only the container's length rules). Mutant E30 turned out to be equivalent (see run_mutations_m07.py).</summary>
    [Fact]
    public void RemovePadding_rejects_an_empty_and_a_short_buffer()
    {
        Assert.Equal(-1, DclCbcEngine.RemovePadding([]));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(new byte[15]));
    }

    /// <summary>
    /// F103 (review F1): the caller's salt, nonce and seed are changed at the moment K_A is about to be derived (after the snapshot was taken).
    /// K_A, the nonce and the AAD must come from the snapshot, so decryption still succeeds with the exact plaintext.
    /// </summary>
    [Theory]
    [InlineData(DclMode.AeadOnly)]
    [InlineData(DclMode.DclInsideAead)]
    public void Changing_the_callers_header_after_the_snapshot_does_not_change_K_A_nonce_or_AAD(DclMode mode)
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var plaintext = Rule(50);
        var container = DclContainer.Encrypt(MasterKey, plaintext, new EncryptionOptions(mode, AeadAlgorithm.Aes256Gcm));
        var changed = false;
        var ctx = new ContainerContext
        {
            Trace = step =>
            {
                if (step == "DeriveAeadKey" && !changed)
                {
                    changed = true;
                    for (var i = ContainerHeader.SaltOffset; i < ContainerHeader.SeedOffset + ContainerHeader.SeedLength; i++)
                    {
                        container[i] ^= 0x33;
                    }
                }
            },
        };
        Assert.Equal(plaintext, ContainerCore.Decrypt(ctx, MasterKey, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.True(changed);
    }
}
