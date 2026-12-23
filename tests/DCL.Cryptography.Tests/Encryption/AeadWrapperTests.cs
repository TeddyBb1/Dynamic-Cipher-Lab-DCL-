using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

public sealed class AeadWrapperTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private const string NistKey = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    private const string NistIv = "cafebabefacedbaddecaf888";
    private const string NistPlain64 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";

    [Fact]
    public void AesGcm_NIST_test_case_15_256_bit_key_no_aad()
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var pt = Hex(NistPlain64);
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        AeadCipher.Seal(AeadAlgorithm.Aes256Gcm, Hex(NistKey), Hex(NistIv), pt, ct, tag, []);
        Assert.Equal("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad", Convert.ToHexStringLower(ct));
        Assert.Equal("b094dac5d93471bdec1a502270e3cc6c", Convert.ToHexStringLower(tag));

        var back = new byte[pt.Length];
        Assert.True(AeadCipher.Open(AeadAlgorithm.Aes256Gcm, Hex(NistKey), Hex(NistIv), ct, tag, back, []));
        Assert.Equal(pt, back);
    }

    [Fact]
    public void AesGcm_NIST_test_case_16_256_bit_key_with_aad()
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var pt = Hex(NistPlain64)[..60];
        var aad = Hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        var ct = new byte[60];
        var tag = new byte[16];
        AeadCipher.Seal(AeadAlgorithm.Aes256Gcm, Hex(NistKey), Hex(NistIv), pt, ct, tag, aad);
        Assert.Equal("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662", Convert.ToHexStringLower(ct));
        Assert.Equal("76fc6ece0f4e1768cddf8853bb2d551b", Convert.ToHexStringLower(tag));

        var back = new byte[60];
        Assert.True(AeadCipher.Open(AeadAlgorithm.Aes256Gcm, Hex(NistKey), Hex(NistIv), ct, tag, back, aad));
        Assert.Equal(pt, back);
        Assert.False(AeadCipher.Open(AeadAlgorithm.Aes256Gcm, Hex(NistKey), Hex(NistIv), ct, tag, back, aad[..19]));
        Assert.All(back, b => Assert.Equal(0, b));
    }

    [Fact]
    public void ChaCha20Poly1305_RFC8439_section_2_8_2()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        var key = Seq(0x80, 32);
        var nonce = Hex("070000004041424344454647");
        var aad = Hex("50515253c0c1c2c3c4c5c6c7");
        var pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."u8.ToArray();
        Assert.Equal(114, pt.Length);
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        AeadCipher.Seal(AeadAlgorithm.ChaCha20Poly1305, key, nonce, pt, ct, tag, aad);
        Assert.Equal(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
            Convert.ToHexStringLower(ct));
        Assert.Equal("1ae10b594f09e26a7e902ecbd0600691", Convert.ToHexStringLower(tag));

        var back = new byte[pt.Length];
        Assert.True(AeadCipher.Open(AeadAlgorithm.ChaCha20Poly1305, key, nonce, ct, tag, back, aad));
        Assert.Equal(pt, back);
        var bad = Flip(tag, 15);
        Assert.False(AeadCipher.Open(AeadAlgorithm.ChaCha20Poly1305, key, nonce, ct, bad, back, aad));
        Assert.All(back, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void Wrong_key_nonce_or_tag_sizes_throw_ArgumentException_and_authentication_failure_returns_false(AeadAlgorithm algorithm)
    {
        SkipUnlessSupported(algorithm);
        var key = new byte[32];
        var nonce = new byte[12];
        var ct = new byte[5];
        var tag = new byte[16];
        Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, new byte[16], nonce, ct, new byte[5], tag, []));
        Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, key, new byte[11], ct, new byte[5], tag, []));
        Assert.Throws<ArgumentException>(() => AeadCipher.Seal(algorithm, key, nonce, ct, new byte[5], new byte[15], []));
        Assert.Throws<ArgumentException>(() => AeadCipher.Open(algorithm, key, nonce, ct, new byte[12], new byte[5], []));
        Assert.False(AeadCipher.Open(algorithm, key, nonce, ct, tag, new byte[5], []));
    }

    [Fact]
    public void Undefined_algorithm_is_never_silently_replaced()
    {
        Assert.False(AeadCipher.IsSupported((AeadAlgorithm)0));
        Assert.Throws<PlatformNotSupportedException>(() => AeadCipher.Seal((AeadAlgorithm)9, new byte[32], new byte[12], new byte[1], new byte[1], new byte[16], []));
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void Support_is_either_real_or_an_explicit_failure_and_the_injected_probe_covers_both_branches(AeadAlgorithm algorithm)
    {
        var key = new byte[32];
        var nonce = new byte[12];
        var tag = new byte[16];
        var ct = new byte[16];
        var real = algorithm == AeadAlgorithm.Aes256Gcm ? System.Security.Cryptography.AesGcm.IsSupported : System.Security.Cryptography.ChaCha20Poly1305.IsSupported;
        Assert.Equal(real, AeadCipher.IsSupported(algorithm));

        // Branch 1: the probe says "unsupported" (injected, so it is exercised on every platform): explicit failure, no fallback, nothing derived or written.
        var log = new List<string>();
        var unsupported = new ContainerContext { IsSupported = _ => false, Trace = log.Add };
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Encrypt(unsupported, key, new byte[8], new EncryptionOptions(DclMode.AeadOnly, algorithm), null, CancellationToken.None));
        Assert.Empty(log);

        // Branch 2: the probe says "supported" and the platform really does: the primitive works. If the platform does not, the primitive itself refuses explicitly.
        if (real)
        {
            AeadCipher.Seal(algorithm, key, nonce, new byte[16], ct, tag, []);
            Assert.True(AeadCipher.Open(algorithm, key, nonce, ct, tag, new byte[16], []));
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(() => AeadCipher.Seal(algorithm, key, nonce, new byte[16], ct, tag, []));
            Assert.Throws<PlatformNotSupportedException>(() => AeadCipher.Open(algorithm, key, nonce, ct, tag, new byte[16], []));
        }

        // A lying probe cannot make an undefined algorithm work: the wrapper never substitutes another one.
        Assert.Throws<PlatformNotSupportedException>(() => AeadCipher.Seal((AeadAlgorithm)9, key, nonce, new byte[16], ct, tag, []));
    }

    // ---- Open: direct tests with caller-owned spans (i4, m6/T6) ----

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void Open_zeroes_a_caller_owned_prefilled_plaintext_span_on_tag_mismatch_for_every_corrupted_part(AeadAlgorithm algorithm)
    {
        SkipUnlessSupported(algorithm);
        var key = Seq(1, 32);
        var nonce = Seq(50, 12);
        var aad = Seq(80, 20);
        var pt = Seq(7, 100);
        var ct = new byte[100];
        var tag = new byte[16];
        AeadCipher.Seal(algorithm, key, nonce, pt, ct, tag, aad);

        var cases = new (string Name, byte[] Key, byte[] Nonce, byte[] Ct, byte[] Tag, byte[] Aad)[]
        {
            ("tag", key, nonce, ct, Flip(tag, 0), aad),
            ("ciphertext", key, nonce, Flip(ct, 99), tag, aad),
            ("aad", key, nonce, ct, tag, Flip(aad, 3)),
            ("nonce", key, Flip(nonce, 11), ct, tag, aad),
            ("key", Flip(key, 31), nonce, ct, tag, aad),
        };
        foreach (var c in cases)
        {
            var output = new byte[100];
            Array.Fill(output, (byte)0xAA);
            Assert.False(AeadCipher.Open(algorithm, c.Key, c.Nonce, c.Ct, c.Tag, output, c.Aad), c.Name);
            Assert.True(output.All(b => b == 0), c.Name + ": plaintext span not zeroed");
        }

        // And success writes the plaintext into the same caller-owned span.
        var good = new byte[100];
        Assert.True(AeadCipher.Open(algorithm, key, nonce, ct, tag, good, aad));
        Assert.Equal(pt, good);
    }

    [Fact]
    public void Only_a_tag_mismatch_is_reported_as_false_and_the_BCL_exception_type_is_distinguishable()
    {
        // i4: AeadCipher.Open catches AuthenticationTagMismatchException only. The BCL throws exactly that type for a bad tag (checked here for both
        // algorithms), so no other CryptographicException is swallowed as "authentication failed". A non-mismatch platform fault cannot be induced from a test.
        foreach (var algorithm in new[] { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 }.Where(Supported))
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var ct = new byte[16];
            var tag = new byte[16];
            var ex = Record.Exception(() =>
            {
                if (algorithm == AeadAlgorithm.Aes256Gcm)
                {
                    using var aes = new System.Security.Cryptography.AesGcm(key, 16);
                    aes.Decrypt(nonce, ct, tag, new byte[16]);
                }
                else
                {
                    using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key);
                    chacha.Decrypt(nonce, ct, tag, new byte[16]);
                }
            });
            Assert.IsType<System.Security.Cryptography.AuthenticationTagMismatchException>(ex);
            Assert.False(AeadCipher.Open(algorithm, key, nonce, ct, tag, new byte[16], []));
        }
    }

    private static byte[] Seq(int start, int length) => Enumerable.Range(0, length).Select(i => (byte)(start + i)).ToArray();

    private static byte[] Flip(byte[] data, int index)
    {
        var copy = (byte[])data.Clone();
        copy[index] ^= 1;
        return copy;
    }
}
