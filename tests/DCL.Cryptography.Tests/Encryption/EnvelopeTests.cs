#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using System.Buffers.Binary;
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

public sealed class EnvelopeTests
{
    private static readonly byte[] Mk = MasterKey;

    /// <summary>Every mode and algorithm combination the platform supports (an unsupported algorithm is never faked or substituted).</summary>
    public static TheoryData<DclMode, AeadAlgorithm> Combinations
    {
        get
        {
            var data = new TheoryData<DclMode, AeadAlgorithm>();
            foreach (var (mode, aead) in SupportedPairs())
            {
                data.Add(mode, aead);
            }

            return data;
        }
    }

    private static IEnumerable<(DclMode Mode, AeadAlgorithm Aead)> SupportedPairs() =>
        new[] { DclMode.AeadOnly, DclMode.DclInsideAead }
            .SelectMany(m => new[] { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 }.Select(a => (m, a)))
            .Where(p => Supported(p.Item2));

    private static byte[] Encrypt(byte[] pt, DclMode mode, AeadAlgorithm aead) => DclEnvelope.Encrypt(Mk, pt, new EncryptionOptions(mode, aead));

    private static int PayloadLength(DclMode mode, int length) => mode == DclMode.AeadOnly ? length : ((length / 16) + 1) * 16;

    // ---- Round trips and shape ----

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Round_trip_for_boundary_lengths(DclMode mode, AeadAlgorithm aead)
    {
        foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33 })
        {
            var pt = Random(length);
            var envelope = Encrypt(pt, mode, aead);
            Assert.Equal(EnvelopeLimits.Overhead + PayloadLength(mode, length), envelope.Length); // 106 + P
            Assert.Equal(pt, DclEnvelope.Decrypt(Mk, envelope));
            Assert.True(DclEnvelope.VerifyAuthentication(Mk, envelope));
        }
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Round_trip_of_one_mebibyte_of_random_data(DclMode mode, AeadAlgorithm aead)
    {
        var pt = Random(1 << 20);
        var envelope = Encrypt(pt, mode, aead);
        Assert.Equal(106 + PayloadLength(mode, pt.Length), envelope.Length);
        Assert.Equal(pt, DclEnvelope.Decrypt(Mk, envelope));
    }

    [Fact]
    public void Header_layout_matches_the_specification_for_both_modes()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var e1 = Encrypt(new byte[10], DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305);
        Assert.Equal("DCLX"u8.ToArray(), e1[..4]);
        Assert.Equal(new byte[] { 0, 1, 2, 0, 0, 0 }, e1[4..10]);
        Assert.All(e1[54..86], b => Assert.Equal(0, b));
        Assert.Equal(10u, BinaryPrimitives.ReadUInt32BigEndian(e1.AsSpan(86)));

        var e2 = Encrypt(new byte[10], DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Equal(new byte[] { 0, 2, 1, 0, 0, 4 }, e2[4..10]);
        Assert.Contains(e2[54..86], b => b != 0);
        Assert.Equal(16u, BinaryPrimitives.ReadUInt32BigEndian(e2.AsSpan(86)));
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Two_encryptions_of_the_same_plaintext_differ_in_salt_nonce_and_ciphertext(DclMode mode, AeadAlgorithm aead)
    {
        var pt = Random(48);
        var a = Encrypt(pt, mode, aead);
        var b = Encrypt(pt, mode, aead);
        Assert.NotEqual(a[10..42], b[10..42]); // salt
        Assert.NotEqual(a[42..54], b[42..54]); // nonce
        Assert.NotEqual(a[90..^16], b[90..^16]); // ciphertext
        if (mode == DclMode.DclInsideAead)
        {
            Assert.NotEqual(a[54..86], b[54..86]); // seed
        }
    }

    [Fact]
    public void Ciphertext_differs_from_plaintext()
    {
        var pt = Enumerable.Repeat((byte)0x41, 64).ToArray();
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            var envelope = Encrypt(pt, mode, AeadAlgorithm.Aes256Gcm);
            Assert.NotEqual(pt, envelope[90..(90 + 64)]);
        }
    }

    [Fact]
    public void Default_options_are_mode_2_with_AES_GCM_and_null_options_use_them()
    {
        Assert.Equal(DclMode.DclInsideAead, EncryptionOptions.Default.Mode);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, EncryptionOptions.Default.Algorithm);
        var envelope = DclEnvelope.Encrypt(Mk, [1, 2, 3]);
        Assert.Equal(2, envelope[5]);
        Assert.Equal(1, envelope[6]);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptionOptions((DclMode)3));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptionOptions(DclMode.AeadOnly, (AeadAlgorithm)0));
    }

    [Fact]
    public void GenerateProfile_returns_a_fresh_valid_V4_profile()
    {
        var p = DclEnvelope.GenerateProfile();
        Assert.Equal(4, p.GeneratorVersion);
        Assert.Equal(40, p.TransformationCount);
        Assert.True(DCL.Cryptography.Generation.CipherProfileGeneratorV4.MatchesGeneratedProfile(p));
    }

    // ---- Master key and limits ----

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Master_keys_that_are_not_32_bytes_are_rejected_everywhere(int length)
    {
        var key = new byte[length];
        var envelope = Encrypt([1], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<ArgumentException>(() => DclEnvelope.Encrypt(key, [1]));
        Assert.Throws<ArgumentException>(() => DclEnvelope.Decrypt(key, envelope));
        Assert.Throws<ArgumentException>(() => DclEnvelope.VerifyAuthentication(key, envelope));
    }

    [Fact]
    public void Plaintext_length_cap_is_64_MiB_inclusive_and_checked_by_a_seam_before_allocation()
    {
        EnvelopeCore.RequirePlaintextLength(0);
        EnvelopeCore.RequirePlaintextLength(67_108_864);
        Assert.Throws<ArgumentOutOfRangeException>(() => EnvelopeCore.RequirePlaintextLength(67_108_865));
        Assert.Throws<ArgumentOutOfRangeException>(() => EnvelopeCore.RequirePlaintextLength(-1));
        Assert.Equal(67_108_864, EnvelopeLimits.MaxPlaintextLength);
        Assert.Equal(67_108_880, EnvelopeLimits.MaxPayloadLength);
    }

    [Fact]
    public void Header_parse_rejects_oversized_payload_claims_without_any_allocation_sized_by_them()
    {
        var header = Encrypt(new byte[1], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm)[..90];
        var big = (byte[])header.Clone();

        // Mode 1: P = 64 MiB is accepted (when the total length matches), 64 MiB + 1 is not.
        BinaryPrimitives.WriteUInt32BigEndian(big.AsSpan(86), 67_108_864);
        _ = EnvelopeHeader.Parse(big, 106L + 67_108_864);
        BinaryPrimitives.WriteUInt32BigEndian(big.AsSpan(86), 67_108_865);
        Assert.Equal(EnvelopeFormatReason.PayloadLength, Assert.Throws<EnvelopeFormatException>(() => EnvelopeHeader.Parse(big, 106L + 67_108_865)).Reason);
        BinaryPrimitives.WriteUInt32BigEndian(big.AsSpan(86), uint.MaxValue);
        Assert.Equal(EnvelopeFormatReason.PayloadLength, Assert.Throws<EnvelopeFormatException>(() => EnvelopeHeader.Parse(big, 106L + uint.MaxValue)).Reason);

        // Mode 2: P must be a multiple of 16 in 16 .. 64 MiB + 16.
        var h2 = Encrypt(new byte[1], DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm)[..90];
        foreach (var (p, ok) in new (uint, bool)[] { (16, true), (67_108_880, true), (67_108_896, false), (0, false), (8, false), (17, false), (67_108_881, false) })
        {
            BinaryPrimitives.WriteUInt32BigEndian(h2.AsSpan(86), p);
            if (ok)
            {
                _ = EnvelopeHeader.Parse(h2, 106L + p);
            }
            else
            {
                Assert.Equal(EnvelopeFormatReason.PayloadLength, Assert.Throws<EnvelopeFormatException>(() => EnvelopeHeader.Parse(h2, 106L + p)).Reason);
            }
        }

        // A tiny real input that claims a huge payload is rejected as a total-length mismatch, before any buffer is rented.
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(86), 67_108_864);
        Assert.Equal("format:TotalLength", Outcome(() => DclEnvelope.Decrypt(Mk, header.Concat(new byte[16]).ToArray())));
    }

    [Fact]
    public void Decrypt_of_input_shorter_than_the_header_is_rejected_as_TooShort()
    {
        Assert.Equal("format:TooShort", Outcome(() => DclEnvelope.Decrypt(Mk, [])));
        Assert.Equal("format:TooShort", Outcome(() => DclEnvelope.Decrypt(Mk, new byte[89])));
    }

    // ---- Exhaustive tamper tests ----

    private static (string Name, DclMode Mode, AeadAlgorithm Aead, byte[] Envelope)[] SmallEnvelopes() => SupportedPairs().Select(c => ($"{c.Mode}/{c.Aead}", c.Mode, c.Aead, Encrypt(Rule(20), c.Mode, c.Aead))).ToArray();

    [Fact]
    public void Every_bit_of_every_header_byte_flipped_is_rejected_with_the_documented_outcome()
    {
        foreach (var (name, mode, _, envelope) in SmallEnvelopes())
        {
            for (var i = 0; i < 90; i++)
            {
                for (var bit = 0; bit < 8; bit++)
                {
                    var outcome = Outcome(() => DclEnvelope.Decrypt(Mk, Flip(envelope, i, (byte)(1 << bit))));
                    var structural = i <= 9 || i >= 86 || (i >= 54 && i < 86 && mode == DclMode.AeadOnly);
                    if (structural)
                    {
                        Assert.StartsWith("format:", outcome, StringComparison.Ordinal);
                    }
                    else
                    {
                        Assert.True(outcome == "failed", $"{name} byte {i} bit {bit}: {outcome}"); // salt, nonce (and the seed in mode 2): authenticated, rejected only by the tag
                    }
                }
            }
        }
    }

    [Fact]
    public void Header_flips_never_authenticate_and_never_decrypt()
    {
        foreach (var (_, _, _, envelope) in SmallEnvelopes())
        {
            for (var i = 0; i < 90; i++)
            {
                var m = Flip(envelope, i, 0xFF);
                Assert.NotEqual("ok", Outcome(() => DclEnvelope.Decrypt(Mk, m)));
                var verified = Outcome(() => DclEnvelope.VerifyAuthentication(Mk, m) ? [] : throw new DecryptionFailedException());
                Assert.NotEqual("ok", verified);
            }
        }
    }

    [Fact]
    public void Truncation_at_every_length_and_one_to_sixteen_trailing_bytes_are_rejected()
    {
        foreach (var (_, _, _, envelope) in SmallEnvelopes())
        {
            for (var length = 0; length < envelope.Length; length++)
            {
                var expected = length < 90 ? "format:TooShort" : "format:TotalLength";
                var cut = envelope[..length];
                Assert.Equal(expected, Outcome(() => DclEnvelope.Decrypt(Mk, cut)));
                Assert.Throws<EnvelopeFormatException>(() => DclEnvelope.VerifyAuthentication(Mk, cut));
            }

            for (var extra = 1; extra <= 16; extra++)
            {
                var longer = envelope.Concat(new byte[extra]).ToArray();
                Assert.Equal("format:TotalLength", Outcome(() => DclEnvelope.Decrypt(Mk, longer)));
            }
        }
    }

    [Fact]
    public void Every_tag_and_ciphertext_byte_flipped_fails_authentication()
    {
        foreach (var (_, _, _, envelope) in SmallEnvelopes())
        {
            for (var i = 90; i < envelope.Length; i++)
            {
                Assert.Equal("failed", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(envelope, i, 0x01))));
                Assert.False(DclEnvelope.VerifyAuthentication(Mk, Flip(envelope, i, 0x80)));
            }
        }
    }

    [Fact]
    public void A_wrong_key_fails_authentication_for_single_bit_changes()
    {
        foreach (var (_, _, _, envelope) in SmallEnvelopes())
        {
            for (var bit = 0; bit < 256; bit += 7)
            {
                var wrong = Flip(Mk, bit / 8, (byte)(1 << (bit % 8)));
                Assert.Equal("failed", Outcome(() => DclEnvelope.Decrypt(wrong, envelope)));
                Assert.False(DclEnvelope.VerifyAuthentication(wrong, envelope));
            }
        }
    }

    [Fact]
    public void Non_zero_seed_in_mode_1_flags_and_inconsistent_payload_length_are_rejected_as_format_errors()
    {
        var m1 = Encrypt(Rule(20), DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Assert.Equal("format:Seed", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 70, 1))));
        Assert.Equal("format:Flags", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 7, 1))));
        Assert.Equal("format:Flags", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 7, 0x80))));
        Assert.Equal("format:PayloadLength", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 86, 0x08)))); // P = 0x08000014 > 64 MiB
        Assert.Equal("format:TotalLength", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 89, 1))));

        var m2 = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Equal("format:PayloadLength", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 89, 1)))); // 17 is not a multiple of 16
        Assert.Equal("format:TotalLength", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 89, 0x10)))); // 0x20 = 32 is valid structurally but does not match the input length
        Assert.Equal("format:GeneratorVersion", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 9, 1)))); // version 5
        Assert.Equal("format:GeneratorVersion", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m1, 9, 4)))); // mode 1 with version 4
        Assert.Equal("format:Magic", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 0, 1))));
        Assert.Equal("format:Version", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 4, 1))));
        Assert.Equal("format:Mode", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 5, 1)))); // mode 3
        Assert.Equal("format:AeadId", Outcome(() => DclEnvelope.Decrypt(Mk, Flip(m2, 6, 4)))); // id 5
    }

    [Fact]
    public void Swapping_the_aead_id_to_another_valid_value_fails_authentication_not_format()
    {
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            var e = Encrypt(Rule(32), mode, AeadAlgorithm.Aes256Gcm);
            var swapped = (byte[])e.Clone();
            swapped[6] = 2;
            Assert.Equal("failed", Outcome(() => DclEnvelope.Decrypt(Mk, swapped)));
        }
    }

    // ---- Policy ----

    [Fact]
    public void Policy_mismatches_are_format_errors_before_any_key_use()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        var ctx = new EnvelopeContext { Trace = log.Add };
        var m2 = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var m1c = Encrypt(Rule(20), DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305);

        string Run(byte[] env, DecryptionPolicy policy)
        {
            return Outcome(() => EnvelopeCore.Decrypt(ctx, Mk, env, policy, CancellationToken.None));
        }

        Assert.Equal("format:PolicyMode", Run(m2, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
        Assert.Equal("format:PolicyMode", Run(m1c, new DecryptionPolicy(allowedModes: [DclMode.DclInsideAead])));
        Assert.Equal("format:PolicyAead", Run(m2, new DecryptionPolicy(allowedAlgorithms: [AeadAlgorithm.ChaCha20Poly1305])));
        Assert.Equal("format:PolicyAead", Run(m1c, new DecryptionPolicy(allowedAlgorithms: [AeadAlgorithm.Aes256Gcm])));
        Assert.Equal("format:PolicyPayloadLength", Run(m2, new DecryptionPolicy(maxPayloadLength: 0)));
        Assert.Empty(log); // no key derivation happened for any of the above

        Assert.Equal("ok", Run(m2, DecryptionPolicy.Default));
        Assert.Equal("ok", Run(m1c, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly], allowedAlgorithms: [AeadAlgorithm.ChaCha20Poly1305])));
        Assert.Throws<EnvelopeFormatException>(() => DclEnvelope.VerifyAuthentication(Mk, m2, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
    }

    [Fact]
    public void Policy_construction_rejects_empty_sets_undefined_values_and_excessive_limits()
    {
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedModes: []));
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedAlgorithms: []));
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedGeneratorVersions: []));
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedGeneratorVersions: [3])); // V4 only in M07 (i5)
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedGeneratorVersions: [4, 9]));
        Assert.Equal([(ushort)4], new DecryptionPolicy(allowedGeneratorVersions: [4, 4]).AllowedGeneratorVersions);
        Assert.Throws<ArgumentException>(() => new DecryptionPolicy(allowedModes: [(DclMode)7]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DecryptionPolicy(maxPayloadLength: EnvelopeLimits.MaxPayloadLength + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DecryptionPolicy(maxPayloadLength: -1));
        Assert.Equal([(ushort)4], DecryptionPolicy.Default.AllowedGeneratorVersions);
        Assert.Equal(EnvelopeLimits.MaxPayloadLength, DecryptionPolicy.Default.MaxPayloadLength);
    }

    // ---- Platform support: no fallback ----

    [Fact]
    public void An_unsupported_algorithm_throws_PlatformNotSupported_and_never_falls_back()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        var noAes = new EnvelopeContext { Trace = log.Add, IsSupported = a => a != AeadAlgorithm.Aes256Gcm };
        Assert.Throws<PlatformNotSupportedException>(() => EnvelopeCore.Encrypt(noAes, Mk, [1], new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None));
        var envelope = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<PlatformNotSupportedException>(() => EnvelopeCore.Decrypt(noAes, Mk, envelope, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Throws<PlatformNotSupportedException>(() => EnvelopeCore.Verify(noAes, Mk, envelope, DecryptionPolicy.Default));
        Assert.Empty(log);

        // The other algorithm still works under the same context: nothing switched automatically.
        var chacha = EnvelopeCore.Encrypt(noAes, Mk, [1], new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305), null, CancellationToken.None);
        Assert.Equal(2, chacha[6]);
    }

    // ---- Cancellation ----

    [Fact]
    public void A_cancelled_token_stops_encrypt_and_decrypt_with_OperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => DclEnvelope.Encrypt(Mk, [1, 2, 3], null, cts.Token));
        var envelope = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<OperationCanceledException>(() => DclEnvelope.Decrypt(Mk, envelope, null, cts.Token));
    }

    // ---- Exceptions never carry secrets ----

    [Fact]
    public void Messages_and_ToString_of_every_failure_never_contain_key_or_plaintext_bytes()
    {
        var key = Seq(32, 0x5C);
        var plaintext = Seq(40, 0xC3);
        var secrets = new List<string>();
        foreach (var bytes in new[] { key, plaintext, key[..16], plaintext[..16] })
        {
            secrets.Add(Convert.ToHexStringLower(bytes));
            secrets.Add(Convert.ToHexString(bytes));
            secrets.Add(Convert.ToBase64String(bytes));
            secrets.Add(BitConverter.ToString(bytes));
            secrets.Add(string.Join(",", bytes));
            secrets.Add(string.Join(" ", bytes));
        }

        var failures = new List<Exception>();
        void Capture(Action a)
        {
            try
            {
                a();
            }
            catch (Exception e)
            {
                failures.Add(e);
            }
        }

        var envelope = DclEnvelope.Encrypt(key, plaintext);
        var wrongKey = Seq(32, 0x7E);
        Capture(() => DclEnvelope.Decrypt(wrongKey, envelope));
        Capture(() => DclEnvelope.Decrypt(key, Flip(envelope, 95, 1)));
        Capture(() => DclEnvelope.Decrypt(key, Flip(envelope, 0, 1)));
        Capture(() => DclEnvelope.Decrypt(key, envelope[..100]));
        Capture(() => DclEnvelope.Decrypt(key, envelope, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
        Capture(() => DclEnvelope.Decrypt(key[..31], envelope));
        Capture(() => DclEnvelope.Encrypt(key[..31], plaintext));
        Capture(() => DclEnvelope.Encrypt(key, plaintext, new EncryptionOptions((DclMode)9)));
        Capture(() => EnvelopeCore.Encrypt(new EnvelopeContext { IsSupported = _ => false }, key, plaintext, EncryptionOptions.Default, null, CancellationToken.None));
        Capture(() => EnvelopeCore.Encrypt(new EnvelopeContext { Layer = new ThrowingLayer(key, plaintext) }, key, plaintext, EncryptionOptions.Default, null, CancellationToken.None));
        Assert.True(failures.Count >= 10);

        foreach (var e in failures)
        {
            foreach (var text in new[] { e.Message, e.ToString(), e.InnerException?.ToString() ?? string.Empty })
            {
                foreach (var secret in secrets)
                {
                    Assert.DoesNotContain(secret, text, StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        Assert.All(failures.OfType<DecryptionFailedException>(), e => Assert.Equal(DecryptionFailedException.ConstantMessage, e.Message));
        Assert.Equal(2, failures.OfType<DecryptionFailedException>().Count());
    }

    private sealed class ThrowingLayer(byte[] key, byte[] plaintext) : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => 48;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> pt, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("secret " + Convert.ToHexStringLower(key) + Convert.ToHexStringLower(plaintext));

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> pt, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("secret");
    }

    [Fact]
    public void Public_exception_types_derive_from_the_library_base_and_expose_no_secret_state()
    {
        Assert.True(typeof(DclCryptographyException).IsAssignableFrom(typeof(EnvelopeFormatException)));
        Assert.True(typeof(DclCryptographyException).IsAssignableFrom(typeof(DecryptionFailedException)));
        Assert.Empty(typeof(DecryptionFailedException).GetProperties(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.DeclaredOnly));
        Assert.Equal("Decryption failed.", DecryptionFailedException.ConstantMessage);
    }

    // ---- Oracle envelopes ----

    [Fact]
    public void Oracle_envelopes_are_reproduced_byte_for_byte_by_the_deterministic_seam_and_decrypt_to_the_plaintext()
    {
        Assert.Equal(12, M07Vectors.Envelopes.Length);
        var mk = Convert.FromHexString(M07Vectors.EnvelopeMk);
        var salt = Convert.FromHexString(M07Vectors.EnvelopeSalt);
        var nonce = Convert.FromHexString(M07Vectors.EnvelopeNonce);
        var seed = Convert.FromHexString(M07Vectors.EnvelopeSeed);
        foreach (var v in M07Vectors.Envelopes)
        {
            var mode = (DclMode)v.Mode;
            var aead = (AeadAlgorithm)v.AeadId;
            var plaintext = Rule(v.PlaintextLength);
            var produced = DclEnvelope.EncryptDeterministic(mk, plaintext, mode, aead, salt, nonce, mode == DclMode.DclInsideAead ? seed : null);
            Assert.Equal(v.Hex, Convert.ToHexStringLower(produced));
            Assert.Equal(106 + v.PayloadLength, produced.Length);

            var oracle = Convert.FromHexString(v.Hex);
            Assert.Equal(plaintext, DclEnvelope.Decrypt(mk, oracle));
            Assert.True(DclEnvelope.VerifyAuthentication(mk, oracle));
        }
    }

    [Fact]
    public void Oracle_rejection_matrix_every_mutation_is_rejected_with_the_same_counts_as_the_oracle()
    {
        var mk = Convert.FromHexString(M07Vectors.EnvelopeMk);
        int flips = 0, truncations = 0, tagFlips = 0, trailing = 0, wrongKey = 0, positive = 0;
        foreach (var v in M07Vectors.Envelopes)
        {
            var env = Convert.FromHexString(v.Hex);
            Assert.Equal(v.PlaintextLength, DclEnvelope.Decrypt(mk, env).Length);
            positive++;
            for (var i = 0; i < 90; i++)
            {
                foreach (var mask in new byte[] { 0x01, 0xFF })
                {
                    Assert.NotEqual("ok", Outcome(() => DclEnvelope.Decrypt(mk, Flip(env, i, mask))));
                    flips++;
                }
            }

            for (var length = 0; length < env.Length; length++)
            {
                var cut = env[..length];
                Assert.NotEqual("ok", Outcome(() => DclEnvelope.Decrypt(mk, cut)));
                truncations++;
            }

            var longer = env.Append((byte)0).ToArray();
            Assert.NotEqual("ok", Outcome(() => DclEnvelope.Decrypt(mk, longer)));
            trailing++;
            for (var t = 0; t < 16; t++)
            {
                Assert.Equal("failed", Outcome(() => DclEnvelope.Decrypt(mk, Flip(env, env.Length - 16 + t, 1))));
                tagFlips++;
            }

            Assert.Equal("failed", Outcome(() => DclEnvelope.Decrypt(Flip(mk, 0, 1), env)));
            wrongKey++;
        }

        Assert.Equal(M07Vectors.OracleHeaderByteFlips, flips);
        Assert.Equal(M07Vectors.OracleTruncations, truncations);
        Assert.Equal(M07Vectors.OracleTagFlips, tagFlips);
        Assert.Equal(M07Vectors.OraclePositive, positive);
        Assert.Equal(12, trailing);
        Assert.Equal(12, wrongKey);
    }

    // ---- m4: the policy is immutable ----

    [Fact]
    public void Policy_collections_are_read_only_views_and_mutating_a_returned_value_cannot_alter_Default()
    {
        var policy = DecryptionPolicy.Default;
        Assert.Null(policy.AllowedModes as DclMode[]);
        Assert.Null(policy.AllowedAlgorithms as AeadAlgorithm[]);
        Assert.Null(policy.AllowedGeneratorVersions as ushort[]);
        Assert.True(((ICollection<DclMode>)policy.AllowedModes).IsReadOnly);
        Assert.Throws<NotSupportedException>(() => ((IList<DclMode>)policy.AllowedModes)[0] = DclMode.DclInsideAead);
        Assert.Throws<NotSupportedException>(() => ((IList<AeadAlgorithm>)policy.AllowedAlgorithms)[0] = AeadAlgorithm.ChaCha20Poly1305);
        Assert.Throws<NotSupportedException>(() => ((IList<ushort>)policy.AllowedGeneratorVersions)[0] = 9);
        Assert.Equal([DclMode.AeadOnly, DclMode.DclInsideAead], DecryptionPolicy.Default.AllowedModes);
        Assert.Equal([AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305], DecryptionPolicy.Default.AllowedAlgorithms);
        Assert.Equal([(ushort)4], DecryptionPolicy.Default.AllowedGeneratorVersions);

        // A caller-supplied array is copied: changing it afterwards does not change the policy.
        var modes = new[] { DclMode.AeadOnly };
        var custom = new DecryptionPolicy(allowedModes: modes);
        modes[0] = DclMode.DclInsideAead;
        Assert.Equal([DclMode.AeadOnly], custom.AllowedModes);
    }
}
