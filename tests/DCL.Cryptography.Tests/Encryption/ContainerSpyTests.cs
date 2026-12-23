#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>Order-of-operations proofs (AEAD_SPECIFICATION.md sections 4 and 5, ENCRYPTION_ENGINE_SPECIFICATION.md section 6).</summary>
public sealed class ContainerSpyTests
{
    private static readonly byte[] Mk = MasterKey;

    private static readonly string[] InnerDecryptSteps = ["Inner.Decrypt", "GenerateProfile", "DeriveTransformKey", "DeriveRoundKeys", "DeriveIv", "CbcDecrypt", "RemovePadding"];

    private static byte[] Make(DclMode mode, AeadAlgorithm aead, int length = 40) => DclContainer.Encrypt(Mk, Rule(length), new EncryptionOptions(mode, aead));

    private static string Decrypt(ContainerContext ctx, byte[] key, byte[] container, DecryptionPolicy? policy = null) =>
        Outcome(() => ContainerCore.Decrypt(ctx, key, container, policy ?? DecryptionPolicy.Default, CancellationToken.None));

    [Theory]
    [InlineData(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm)]
    [InlineData(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm)]
    [InlineData(DclMode.DclInsideAead, AeadAlgorithm.ChaCha20Poly1305)]
    public void Successful_decrypt_derives_only_the_AEAD_key_first_and_the_DCL_steps_only_after_the_tag(DclMode mode, AeadAlgorithm aead)
    {
        SkipUnlessSupported(aead);
        var log = new List<string>();
        Assert.Equal("ok", Decrypt(SpyContext(log, useDclLayer: mode != DclMode.AeadOnly), Mk, Make(mode, aead)));
        Assert.Equal(["DeriveAeadKey", "AeadOpen"], log.Take(2));
        Assert.Equal(mode == DclMode.AeadOnly ? ["Inner.Decrypt"] : InnerDecryptSteps, log.Skip(2));
        Assert.Single(log, "DeriveAeadKey"); // exactly one K_A derivation
    }

    [Fact]
    public void Tag_failure_runs_no_inner_call_no_KT_derivation_no_profile_generation_no_padding_removal()
    {
        foreach (var aead in new[] { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 }.Where(Supported))
        {
            var container = Make(DclMode.DclInsideAead, aead);
            var failures = new List<byte[]>
            {
                Flip(container, container.Length - 1, 1), // tag
                Flip(container, 101, 1), // ciphertext
                Flip(container, 14, 1), // salt
                Flip(container, 47, 1), // nonce
                Flip(container, 60, 1), // seed (authenticated)
            };
            foreach (var bad in failures)
            {
                var log = new List<string>();
                Assert.Equal("failed", Decrypt(SpyContext(log), Mk, bad));
                Assert.Equal(["DeriveAeadKey", "AeadOpen"], log);
            }

            var wrong = new List<string>();
            Assert.Equal("failed", Decrypt(SpyContext(wrong), Flip(Mk, 3, 1), container));
            Assert.Equal(["DeriveAeadKey", "AeadOpen"], wrong);
        }
    }

    [Fact]
    public void Format_and_policy_failures_derive_no_key_at_all()
    {
        var container = Make(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        Assert.StartsWith("format:", Decrypt(SpyContext(log), Mk, container[..^1]), StringComparison.Ordinal);
        Assert.StartsWith("format:", Decrypt(SpyContext(log), Mk, Flip(container, 0, 1)), StringComparison.Ordinal);
        Assert.StartsWith("format:", Decrypt(SpyContext(log), Mk, container, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])), StringComparison.Ordinal);
        Assert.Empty(log);
    }

    [Fact]
    public void VerifyAuthentication_never_runs_the_DCL_steps_even_for_a_valid_container()
    {
        var container = Make(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        Assert.True(ContainerCore.Verify(SpyContext(log), Mk, container, DecryptionPolicy.Default));
        Assert.Equal(["DeriveAeadKey", "AeadOpen"], log);

        log.Clear();
        Assert.False(ContainerCore.Verify(SpyContext(log), Mk, Flip(container, container.Length - 1, 1), DecryptionPolicy.Default));
        Assert.Equal(["DeriveAeadKey", "AeadOpen"], log);
    }

    [Fact]
    public void Encrypt_order_is_profile_then_transform_keys_then_CBC_then_AEAD_key_then_seal()
    {
        var log = new List<string>();
        var container = ContainerCore.Encrypt(SpyContext(log), Mk, Rule(40), new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        Assert.Equal(
            ["Inner.GetPayloadLength", "Inner.Encrypt", "GenerateProfile", "DeriveTransformKey", "DeriveRoundKeys", "DeriveIv", "CbcEncrypt", "DeriveAeadKey", "AeadSeal"],
            log);
        Assert.Equal(40, DclContainer.Decrypt(Mk, container).Length);

        log.Clear();
        _ = ContainerCore.Encrypt(SpyContext(log, useDclLayer: false), Mk, Rule(40), new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        Assert.Equal(["Inner.GetPayloadLength", "Inner.Encrypt", "DeriveAeadKey", "AeadSeal"], log);
    }

    [Fact]
    public void A_post_authentication_inner_failure_gives_the_same_single_exception_as_a_tag_failure()
    {
        // A faulty encryptor: the identity layer in mode 2 writes an unpadded payload with a zero seed; the real layer then
        // fails the padding check after the tag verified. The outcome must be indistinguishable from a tag failure.
        // Fixed salt: with a random one the padding is valid by chance in about 1 of 256 runs (M08 finding).
        var faulty = ContainerCore.Encrypt(new ContainerContext { Layer = IdentityInnerLayer.Instance, FixedSalt = new byte[32], FixedNonce = new byte[12] }, Mk, new byte[32], new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        var log = new List<string>();
        var ex = Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(SpyContext(log), Mk, faulty, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Equal(["DeriveAeadKey", "AeadOpen", .. InnerDecryptSteps], log); // the inner layer did run: the tag verified
        Assert.Equal(DecryptionFailedException.ConstantMessage, ex.Message);
        Assert.Null(ex.InnerException);

        var tagFailure = Assert.Throws<DecryptionFailedException>(() => DclContainer.Decrypt(Mk, Flip(faulty, faulty.Length - 1, 1)));
        Assert.Equal(tagFailure.Message, ex.Message);
        Assert.Equal(tagFailure.GetType(), ex.GetType());
        Assert.Equal(tagFailure.ToString().Split('\n')[0], ex.ToString().Split('\n')[0]);
    }

    [Fact]
    public void Any_inner_exception_after_authentication_becomes_the_constant_failure_except_the_callers_own_cancellation()
    {
        var container = Make(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var boom = new ContainerContext { Layer = new FailingLayer(new InvalidOperationException("detail-xyz")) };
        var ex = Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(boom, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.DoesNotContain("xyz", ex.ToString(), StringComparison.Ordinal);

        // m3 (deliberate change): an OperationCanceledException from the inner layer that is NOT caused by the caller's token
        // (e.g. an internal timeout or a linked source inside a layer) is an inner failure and becomes the constant failure.
        // Before the fix it escaped as OperationCanceledException and so was distinguishable from every other post-authentication failure.
        var foreign = new ContainerContext { Layer = new FailingLayer(new OperationCanceledException("internal timeout")) };
        var foreignFailure = Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(foreign, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Equal(DecryptionFailedException.ConstantMessage, foreignFailure.Message);
        Assert.DoesNotContain("timeout", foreignFailure.ToString(), StringComparison.Ordinal);

        // The caller's own cancellation (token requested) still surfaces as OperationCanceledException, also when the layer throws it.
        using var cts = new CancellationTokenSource();
        var cancelling = new ContainerContext { Layer = new CancellingLayer(cts) };
        Assert.ThrowsAny<OperationCanceledException>(() => ContainerCore.Decrypt(cancelling, Mk, container, DecryptionPolicy.Default, cts.Token));

        var encrypt = Assert.Throws<InvalidOperationException>(() => ContainerCore.Encrypt(boom, Mk, [1], Dcl2, null, CancellationToken.None));
        Assert.Equal("The inner layer failed.", encrypt.Message);

        // Same rule on encrypt: a foreign OCE is an inner failure, the caller's own cancellation is not.
        var foreignEncrypt = Assert.Throws<InvalidOperationException>(() => ContainerCore.Encrypt(foreign, Mk, [1], Dcl2, null, CancellationToken.None));
        Assert.Equal("The inner layer failed.", foreignEncrypt.Message);
        using var cts2 = new CancellationTokenSource();
        Assert.ThrowsAny<OperationCanceledException>(() => ContainerCore.Encrypt(new ContainerContext { Layer = new CancellingLayer(cts2) }, Mk, [1], Dcl2, null, cts2.Token));
    }

    private sealed class CancellingLayer(CancellationTokenSource source) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => 16;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
        {
            source.Cancel();
            throw new OperationCanceledException(source.Token);
        }

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
        {
            source.Cancel();
            throw new OperationCanceledException(source.Token);
        }
    }

    private sealed class FailingLayer(Exception exception) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => 16;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken) => throw exception;

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken) => throw exception;
    }

    // ---- Identity inner layer: same protection outcomes ----

    [Fact]
    public void The_identity_layer_gives_the_same_outcome_for_every_tamper_as_the_DCL_layer()
    {
        // Same shape for both: mode 2 with P = 16 (DCL: 15-byte plaintext padded; identity: 16-byte plaintext, no padding).
        var dcl = ContainerCore.Encrypt(ContainerContext.Production, Mk, Rule(15), new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        var idCtx = new ContainerContext { Layer = IdentityInnerLayer.Instance };
        var identity = ContainerCore.Encrypt(idCtx, Mk, Rule(16), new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        Assert.Equal(dcl.Length, identity.Length);
        Assert.Equal(Rule(16), ContainerCore.Decrypt(idCtx, Mk, identity, DecryptionPolicy.Default, CancellationToken.None));

        var mutations = new List<Func<byte[], byte[]>>();
        for (var i = 0; i < dcl.Length; i++)
        {
            var index = i;
            mutations.Add(e => Flip(e, index, 0x01));
        }

        for (var length = 0; length < dcl.Length; length++)
        {
            var l = length;
            mutations.Add(e => e[..l]);
        }

        for (var extra = 1; extra <= 16; extra++)
        {
            var x = extra;
            mutations.Add(e => e.Concat(new byte[x]).ToArray());
        }

        foreach (var mutate in mutations)
        {
            var a = Outcome(() => DclContainer.Decrypt(Mk, mutate(dcl)));
            var b = Outcome(() => ContainerCore.Decrypt(idCtx, Mk, mutate(identity), DecryptionPolicy.Default, CancellationToken.None));
            Assert.Equal(a, b);
            Assert.NotEqual("ok", a);
        }

        Assert.Equal("failed", Outcome(() => ContainerCore.Decrypt(idCtx, Flip(Mk, 0, 1), identity, DecryptionPolicy.Default, CancellationToken.None)));
    }

    [Fact]
    public void The_identity_layer_makes_no_inner_derivations_and_mode_1_uses_it_by_default()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        var log = new List<string>();
        var container = ContainerCore.Encrypt(SpyContext(log, useDclLayer: false), Mk, Rule(33), new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305), null, CancellationToken.None);
        Assert.DoesNotContain("DeriveTransformKey", log);
        Assert.DoesNotContain("GenerateProfile", log);

        // Mode 1 with the production layer selection never derives K_T either.
        var productionLog = new List<string>();
        var ctx = new ContainerContext { Trace = productionLog.Add };
        Assert.Equal(Rule(33), ContainerCore.Decrypt(ctx, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Equal(["DeriveAeadKey", "AeadOpen"], productionLog);
    }
}
