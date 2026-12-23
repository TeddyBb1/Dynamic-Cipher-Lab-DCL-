#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;
using DCL.Cryptography.KeyManagement;
using DCL.Cryptography.Transformations;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// Tests added after the M07 mutation run (tools/research/run_mutations_m07.py): each one kills a mutant that survived the original suite.
/// The mutation ids in the comments refer to docs/crypto/data/m07_mutations_summary.md.
/// </summary>
public sealed class M07MutationKillTests
{
    private static readonly byte[] Mk = MasterKey;

    // ---------------------------------------------------------------- key schedule (K35, K36, K40)

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(0)]
    [InlineData(64)]
    public void K35_K36_the_transform_key_must_be_exactly_32_bytes_for_round_keys_and_iv(int length)
    {
        var kt = new byte[length];
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveRoundKeys(kt, 8, new byte[128]));
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveIv(kt, 8, new byte[16]));
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(0)]
    public void K40_the_salt_must_be_exactly_32_bytes_for_the_transform_key(int length)
    {
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveTransformKey(Mk, new byte[length], new byte[32]));
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(Mk, new byte[length], 1, 1, new byte[32]));
    }

    // ---------------------------------------------------------------- CBC engine (E27, E29, E46, E47, E48)

    private static (ExperimentalTransformationPipeline Pipeline, byte[] Iv) NewPipeline()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seq(32, 0));
        var kt = new byte[32];
        var rk = new byte[128];
        var iv = new byte[16];
        DclKeySchedule.DeriveTransformKey(Seq(32, 0), Seq(32, 0x80), kt);
        DclKeySchedule.DeriveRoundKeys(kt, 8, rk);
        DclKeySchedule.DeriveIv(kt, 8, iv);
        return (ExperimentalTransformationPipeline.Create(profile, rk), iv);
    }

    [Fact]
    public void E27_a_pad_byte_of_17_is_rejected_even_when_the_block_holds_seventeen_equal_bytes_before_it()
    {
        var padded = new byte[48];
        Array.Fill(padded, (byte)17, 16, 32); // the whole last two blocks are 0x11: a pad of 17 would be "valid" for a 16-byte check window
        Assert.Equal(-1, DclCbcEngine.RemovePadding(padded));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(padded[..32]));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(31)]
    [InlineData(33)]
    public void E29_a_length_that_is_not_a_multiple_of_16_is_rejected_whatever_its_last_byte(int length)
    {
        for (var pad = 1; pad <= 16; pad++)
        {
            var data = new byte[length];
            Array.Fill(data, (byte)pad);
            Assert.Equal(-1, DclCbcEngine.RemovePadding(data));
        }
    }

    [Fact]
    public void E46_the_iv_must_have_exactly_16_bytes()
    {
        var (pipeline, _) = NewPipeline();
        using (pipeline)
        {
            var payload = new byte[32];
            var back = new byte[32];
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, new byte[17], new byte[16], payload, CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, new byte[15], new byte[16], payload, CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, new byte[17], payload, back, CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, new byte[15], payload, back, CancellationToken.None));
        }
    }

    [Fact]
    public void E47_the_encrypt_payload_buffer_must_have_exactly_the_padded_length()
    {
        var (pipeline, iv) = NewPipeline();
        using (pipeline)
        {
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[16], new byte[48], CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[16], new byte[16], CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[0], new byte[17], CancellationToken.None));
        }
    }

    [Fact]
    public void E48_the_decrypt_destination_must_have_exactly_the_payload_length()
    {
        var (pipeline, iv) = NewPipeline();
        using (pipeline)
        {
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[32], new byte[48], CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[32], new byte[16], CancellationToken.None));
        }
    }

    // ---------------------------------------------------------------- container header (H09, H10, H25)

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(255)]
    public void H09_H10_an_undefined_aead_id_is_rejected_by_the_structure_check_not_by_the_policy(byte aeadId)
    {
        var container = DclContainer.Encrypt(Mk, Random(40), Dcl2);
        var tampered = Flip(container, ContainerHeader.AeadIdOffset, (byte)(container[ContainerHeader.AeadIdOffset] ^ aeadId));
        Assert.Equal(aeadId, tampered[ContainerHeader.AeadIdOffset]);
        var ex = Assert.Throws<ContainerFormatException>(() => DclContainer.Decrypt(Mk, tampered));
        Assert.Equal(ContainerFormatReason.AeadId, ex.Reason);
        ex = Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(tampered));
        Assert.Equal(ContainerFormatReason.AeadId, ex.Reason);
    }

    [Theory]
    [InlineData(DclMode.AeadOnly, -1, false)]
    [InlineData(DclMode.AeadOnly, 0, true)]
    [InlineData(DclMode.AeadOnly, ContainerLimits.MaxPlaintextLength, true)]
    [InlineData(DclMode.AeadOnly, ContainerLimits.MaxPlaintextLength + 1L, false)]
    [InlineData(DclMode.DclInsideAead, -16, false)]
    [InlineData(DclMode.DclInsideAead, 0, false)]
    [InlineData(DclMode.DclInsideAead, 16, true)]
    public void H25_the_payload_length_predicate_has_exact_bounds(DclMode mode, long length, bool expected)
    {
        Assert.Equal(expected, ContainerHeader.IsValidPayloadLength(mode, length));
    }

    [Theory]
    [InlineData(DclMode.DclInsideAead, 8, false)]
    [InlineData(DclMode.DclInsideAead, 24, false)]
    [InlineData(DclMode.DclInsideAead, 32, true)]
    [InlineData(DclMode.DclInsideAead, ContainerLimits.MaxPayloadLength, true)]
    [InlineData(DclMode.DclInsideAead, ContainerLimits.MaxPayloadLength + 1L, false)]
    [InlineData(DclMode.DclInsideAead, ContainerLimits.MaxPayloadLength + 16L, false)]
    public void H30_H32_mode_2_payload_lengths_must_be_multiples_of_16_within_the_cap(DclMode mode, long length, bool expected)
    {
        Assert.Equal(expected, ContainerHeader.IsValidPayloadLength(mode, length));
    }

    [Theory]
    [InlineData(0, 95)]
    [InlineData(95, 200)]
    [InlineData(96, 95)]
    [InlineData(96, 0)]
    public void H37_H38_a_header_or_claimed_total_below_96_bytes_is_TooShort(int headerLength, long totalLength)
    {
        var container = DclContainer.Encrypt(Mk, Random(20), Dcl2);
        var ex = Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(container.AsSpan(0, headerLength), totalLength));
        Assert.Equal(ContainerFormatReason.TooShort, ex.Reason);
        Assert.Equal(ContainerFormatReason.TooShort, Assert.Throws<ContainerFormatException>(() => DclContainer.Decrypt(Mk, new byte[95])).Reason);
    }

    // ---------------------------------------------------------------- policy (H47, H48, P14)

    [Fact]
    public void H47_H48_the_policy_payload_cap_is_inclusive_in_both_modes()
    {
        var m2 = DclContainer.Encrypt(Mk, Random(0), new EncryptionOptions(DclMode.DclInsideAead)); // payload 16
        Assert.Equal(16, m2.Length - ContainerLimits.Overhead);
        Assert.Empty(DclContainer.Decrypt(Mk, m2, new DecryptionPolicy(maxPayloadLength: 16)));
        Assert.Equal(ContainerFormatReason.PolicyPayloadLength, Assert.Throws<ContainerFormatException>(() => DclContainer.Decrypt(Mk, m2, new DecryptionPolicy(maxPayloadLength: 15))).Reason);
        Assert.True(DclContainer.VerifyAuthentication(Mk, m2, new DecryptionPolicy(maxPayloadLength: 16)));
        Assert.Equal(ContainerFormatReason.PolicyPayloadLength, Assert.Throws<ContainerFormatException>(() => DclContainer.VerifyAuthentication(Mk, m2, new DecryptionPolicy(maxPayloadLength: 15))).Reason);

        var m1 = DclContainer.Encrypt(Mk, Random(100), new EncryptionOptions(DclMode.AeadOnly));
        Assert.Equal(100, DclContainer.Decrypt(Mk, m1, new DecryptionPolicy(maxPayloadLength: 100)).Length);
        Assert.Equal(ContainerFormatReason.PolicyPayloadLength, Assert.Throws<ContainerFormatException>(() => DclContainer.Decrypt(Mk, m1, new DecryptionPolicy(maxPayloadLength: 99))).Reason);
    }

    [Fact]
    public void P14_an_undefined_algorithm_in_the_policy_is_rejected()
    {
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(null, [(AeadAlgorithm)9]));
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(null, [AeadAlgorithm.Aes256Gcm, (AeadAlgorithm)0]));
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy([(DclMode)7]));
    }

    // ---------------------------------------------------------------- AEAD wrapper (A07, A09, A11-A14)

    [Fact]
    public void A07_Open_with_an_undefined_algorithm_throws_and_leaves_no_plaintext()
    {
        var plaintext = new byte[16];
        Array.Fill(plaintext, (byte)0xAA);
        Assert.Throws<PlatformNotSupportedException>(() => AeadCipher.Open((AeadAlgorithm)9, new byte[32], new byte[12], new byte[16], new byte[16], plaintext, []));
        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void A09_Open_zeroes_a_pre_filled_plaintext_buffer_on_a_tag_failure(AeadAlgorithm algorithm)
    {
        var key = Seq(32, 1);
        var nonce = Seq(12, 50);
        var plaintext = Random(40);
        var ct = new byte[40];
        var tag = new byte[16];
        AeadCipher.Seal(algorithm, key, nonce, plaintext, ct, tag, []);
        tag[0] ^= 1;
        var output = new byte[40];
        Array.Fill(output, (byte)0xAA);
        Assert.False(AeadCipher.Open(algorithm, key, nonce, ct, tag, output, []));
        Assert.All(output, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void A11_A12_A13_A14_the_wrapper_itself_rejects_wrong_key_nonce_and_tag_lengths_with_its_own_message(AeadAlgorithm algorithm)
    {
        var ct = new byte[8];
        foreach (var keyLength in new[] { 31, 33 })
        {
            var e = Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, new byte[keyLength], new byte[12], new byte[8], ct, new byte[16], []));
            Assert.Contains("The AEAD key must have 32 bytes", e.Message);
            e = Assert.Throws<ArgumentException>(() => AeadCipher.Open(algorithm, new byte[keyLength], new byte[12], ct, new byte[16], new byte[8], []));
            Assert.Contains("The AEAD key must have 32 bytes", e.Message);
        }

        foreach (var nonceLength in new[] { 11, 13 })
        {
            var e = Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, new byte[32], new byte[nonceLength], new byte[8], ct, new byte[16], []));
            Assert.Contains("The nonce must have 12 bytes", e.Message);
            e = Assert.Throws<ArgumentException>(() => AeadCipher.Open(algorithm, new byte[32], new byte[nonceLength], ct, new byte[16], new byte[8], []));
            Assert.Contains("The nonce must have 12 bytes", e.Message);
        }

        foreach (var tagLength in new[] { 15, 17 })
        {
            var e = Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, new byte[32], new byte[12], new byte[8], ct, new byte[tagLength], []));
            Assert.Contains("The tag must have 16 bytes", e.Message);
            e = Assert.Throws<ArgumentException>(() => AeadCipher.Open(algorithm, new byte[32], new byte[12], ct, new byte[tagLength], new byte[8], []));
            Assert.Contains("The tag must have 16 bytes", e.Message);
        }
    }

    // ---------------------------------------------------------------- container core (C02, C03, C06, C11, C12, C14, C22, C52, C60, C62, C72)

    [Fact]
    public void C02_C03_a_wrong_master_key_length_is_an_ArgumentException_even_before_the_container_is_parsed()
    {
        var garbage = new byte[200];
        foreach (var keyLength in new[] { 0, 31, 33 })
        {
            Assert.Throws<ArgumentException>(() => DclContainer.Decrypt(new byte[keyLength], garbage));
            Assert.Throws<ArgumentException>(() => DclContainer.VerifyAuthentication(new byte[keyLength], garbage));
            Assert.Throws<ArgumentException>(() => DclContainer.Encrypt(new byte[keyLength], garbage));
        }
    }

    [Fact]
    public void C06_a_plaintext_above_64_MiB_is_an_ArgumentOutOfRangeException_in_both_modes()
    {
        var big = new byte[ContainerLimits.MaxPlaintextLength + 1];
        Assert.Throws<ArgumentOutOfRangeException>(() => DclContainer.Encrypt(Mk, big, new EncryptionOptions(DclMode.AeadOnly)));
        Assert.Throws<ArgumentOutOfRangeException>(() => DclContainer.Encrypt(Mk, big, new EncryptionOptions(DclMode.DclInsideAead)));
    }

    [Fact]
    public void C11_C12_null_options_and_null_policy_are_ArgumentNullExceptions()
    {
        var container = DclContainer.Encrypt(Mk, Random(10), Dcl2);
        Assert.Throws<ArgumentNullException>(() => ContainerCore.Encrypt(ContainerContext.Production, Mk, new byte[5], null!, null, CancellationToken.None));
        Assert.Throws<ArgumentNullException>(() => ContainerCore.Decrypt(ContainerContext.Production, Mk, container, null!, CancellationToken.None));
        Assert.Throws<ArgumentNullException>(() => ContainerCore.Verify(ContainerContext.Production, Mk, container, null!));
    }

    [Fact]
    public void C14_an_already_cancelled_encrypt_never_reaches_the_inner_layer()
    {
        var log = new List<string>();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => ContainerCore.Encrypt(SpyContext(log), Mk, Random(64), Dcl2, null, cts.Token));
        Assert.Empty(log);
        Assert.Throws<OperationCanceledException>(() => ContainerCore.Decrypt(SpyContext(log), Mk, DclContainer.Encrypt(Mk, Random(8), Dcl2), DecryptionPolicy.Default, cts.Token));
        Assert.Empty(log);
    }

    /// <summary>A layer that lets the tests dictate the payload length and the plaintext length it reports.</summary>
    private sealed class LyingLayer(int payloadLength, int reportedPlaintextLength) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => payloadLength;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
        {
            seed.Clear();
            payload.Fill(0x42);
        }

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken) => reportedPlaintextLength;
    }

    [Theory]
    [InlineData(DclMode.DclInsideAead, 17)] // not a multiple of 16
    [InlineData(DclMode.DclInsideAead, 0)] // below the minimum
    [InlineData(DclMode.DclInsideAead, 24)]
    [InlineData(DclMode.AeadOnly, -1)]
    public void C22_a_layer_that_reports_a_structurally_invalid_payload_length_fails_uniformly(DclMode mode, int payloadLength)
    {
        var context = new ContainerContext { Layer = new LyingLayer(payloadLength, 0) };
        var ex = Assert.Throws<InvalidOperationException>(() => ContainerCore.Encrypt(context, Mk, Random(5), new EncryptionOptions(mode), null, CancellationToken.None));
        Assert.Equal("The inner layer failed.", ex.Message);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(100)]
    public void C60_C62_a_layer_that_reports_a_plaintext_longer_than_the_payload_is_a_decryption_failure(int extra)
    {
        var container = ContainerCore.Encrypt(new ContainerContext { Layer = new LyingLayer(17, 0) }, Mk, Random(17), new EncryptionOptions(DclMode.AeadOnly), null, CancellationToken.None);
        Assert.Equal(17, container.Length - ContainerLimits.Overhead);
        Assert.Equal(17, ContainerCore.Decrypt(new ContainerContext { Layer = new LyingLayer(17, 17) }, Mk, container, DecryptionPolicy.Default, CancellationToken.None).Length);
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(new ContainerContext { Layer = new LyingLayer(17, 17 + extra) }, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
    }

    [Fact]
    public void M08_a_plaintext_above_64_MiB_is_a_decryption_failure_even_when_the_payload_is_legal()
    {
        const int Payload = ContainerLimits.MaxPayloadLength;
        var container = ContainerCore.Encrypt(new ContainerContext { Layer = new LyingLayer(Payload, 0) }, Mk, Random(17), Dcl2, null, CancellationToken.None);
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(new ContainerContext { Layer = new LyingLayer(Payload, ContainerLimits.MaxPlaintextLength + 1) }, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Equal(ContainerLimits.MaxPlaintextLength, ContainerCore.Decrypt(new ContainerContext { Layer = new LyingLayer(Payload, ContainerLimits.MaxPlaintextLength) }, Mk, container, DecryptionPolicy.Default, CancellationToken.None).Length);
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(0)]
    public void C72_a_fixed_salt_or_nonce_of_the_wrong_length_is_rejected(int length)
    {
        Assert.Throws<ArgumentException>(() => DclContainer.EncryptDeterministic(Mk, new byte[4], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm, new byte[length], new byte[12], null));
        Assert.Throws<ArgumentException>(() => DclContainer.EncryptDeterministic(Mk, new byte[4], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm, new byte[32], new byte[length == 33 ? 13 : length == 31 ? 11 : 0], null));
    }

    /// <summary>Builds a container by hand whose header claims <paramref name="claimed"/> but whose body was sealed with <paramref name="actual"/> under the K_A of the claimed algorithm.</summary>
    private static byte[] CrossAlgorithmContainer(AeadAlgorithm claimed, AeadAlgorithm actual)
    {
        var plaintext = Random(33);
        var salt = Seq(32, 3);
        var nonce = Seq(12, 90);
        var header = new byte[ContainerLimits.HeaderLength];
        ContainerHeader.Write(header, DclMode.AeadOnly, claimed, plaintext.Length);
        salt.CopyTo(header.AsSpan(ContainerHeader.SaltOffset));
        nonce.CopyTo(header.AsSpan(ContainerHeader.NonceOffset));
        var keyA = new byte[32];
        DclKeySchedule.DeriveAeadKey(Mk, salt, (byte)DclMode.AeadOnly, (byte)claimed, keyA);
        var ct = new byte[plaintext.Length];
        var tag = new byte[16];
        AeadCipher.Seal(actual, keyA, nonce, plaintext, ct, tag, header);
        return [.. header, .. ct, .. tag];
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305, AeadAlgorithm.Aes256Gcm)]
    public void C52_there_is_no_fallback_to_the_other_AEAD_algorithm(AeadAlgorithm claimed, AeadAlgorithm actual)
    {
        var good = CrossAlgorithmContainer(claimed, claimed);
        Assert.Equal(33, DclContainer.Decrypt(Mk, good).Length); // the hand-built layout is valid
        var cross = CrossAlgorithmContainer(claimed, actual);
        Assert.Throws<DecryptionFailedException>(() => DclContainer.Decrypt(Mk, cross));
        Assert.False(DclContainer.VerifyAuthentication(Mk, cross));
    }
}
