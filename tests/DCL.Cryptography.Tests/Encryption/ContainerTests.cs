#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using System.Buffers.Binary;
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

public sealed class ContainerTests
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

    private static byte[] Encrypt(byte[] pt, DclMode mode, AeadAlgorithm aead) => DclContainer.Encrypt(Mk, pt, new EncryptionOptions(mode, aead));

    private static int PayloadLength(DclMode mode, int length) => mode == DclMode.AeadOnly ? length : ((length / 16) + 1) * 16;

    // ---- Round trips and shape ----

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Round_trip_for_boundary_lengths(DclMode mode, AeadAlgorithm aead)
    {
        foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33 })
        {
            var pt = Random(length);
            var container = Encrypt(pt, mode, aead);
            Assert.Equal(ContainerLimits.Overhead + PayloadLength(mode, length), container.Length); // 112 + P
            Assert.Equal(pt, DclContainer.Decrypt(Mk, container));
            Assert.True(DclContainer.VerifyAuthentication(Mk, container));
        }
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Round_trip_of_one_mebibyte_of_random_data(DclMode mode, AeadAlgorithm aead)
    {
        var pt = Random(1 << 20);
        var container = Encrypt(pt, mode, aead);
        Assert.Equal(112 + PayloadLength(mode, pt.Length), container.Length);
        Assert.Equal(pt, DclContainer.Decrypt(Mk, container));
    }

    [Fact]
    public void Header_layout_matches_the_specification_for_both_modes()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var e1 = Encrypt(new byte[10], DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305);
        Assert.Equal("DCLC"u8.ToArray(), e1[..4]);
        Assert.Equal(new byte[] { 0, 1, 1, 2, 1, 0, 0, 0 }, e1[4..12]);
        Assert.All(e1[56..88], b => Assert.Equal(0, b));
        Assert.Equal(10ul, BinaryPrimitives.ReadUInt64BigEndian(e1.AsSpan(88)));

        var e2 = Encrypt(new byte[10], DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Equal(new byte[] { 0, 1, 2, 1, 1, 0, 0, 4 }, e2[4..12]);
        Assert.Contains(e2[56..88], b => b != 0);
        Assert.Equal(16ul, BinaryPrimitives.ReadUInt64BigEndian(e2.AsSpan(88)));
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public void Two_encryptions_of_the_same_plaintext_differ_in_salt_nonce_and_ciphertext(DclMode mode, AeadAlgorithm aead)
    {
        var pt = Random(48);
        var a = Encrypt(pt, mode, aead);
        var b = Encrypt(pt, mode, aead);
        Assert.NotEqual(a[12..44], b[12..44]); // salt
        Assert.NotEqual(a[44..56], b[44..56]); // nonce
        Assert.NotEqual(a[96..^16], b[96..^16]); // ciphertext
        if (mode == DclMode.DclInsideAead)
        {
            Assert.NotEqual(a[56..88], b[56..88]); // seed
        }
    }

    [Fact]
    public void Ciphertext_differs_from_plaintext()
    {
        var pt = Enumerable.Repeat((byte)0x41, 64).ToArray();
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            var container = Encrypt(pt, mode, AeadAlgorithm.Aes256Gcm);
            Assert.NotEqual(pt, container[96..(96 + 64)]);
        }
    }

    [Fact]
    public void Default_options_are_the_standard_AEAD_only_mode_with_AES_GCM_and_null_options_use_them()
    {
        Assert.Equal(DclMode.AeadOnly, EncryptionOptions.Default.Mode);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, EncryptionOptions.Default.Algorithm);
        var container = DclContainer.Encrypt(Mk, [1, 2, 3]);
        Assert.Equal(1, container[6]);
        Assert.Equal(1, container[7]);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptionOptions((DclMode)3));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptionOptions(DclMode.AeadOnly, (AeadAlgorithm)0));
    }

    [Fact]
    public void GenerateProfile_returns_a_fresh_valid_V4_profile()
    {
        var p = DclContainer.GenerateProfile();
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
        var container = Encrypt([1], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<ArgumentException>(() => DclContainer.Encrypt(key, [1]));
        Assert.Throws<ArgumentException>(() => DclContainer.Decrypt(key, container));
        Assert.Throws<ArgumentException>(() => DclContainer.VerifyAuthentication(key, container));
    }

    [Fact]
    public void Plaintext_length_cap_is_64_MiB_inclusive_and_checked_by_a_seam_before_allocation()
    {
        ContainerCore.RequirePlaintextLength(0);
        ContainerCore.RequirePlaintextLength(67_108_864);
        Assert.Throws<ArgumentOutOfRangeException>(() => ContainerCore.RequirePlaintextLength(67_108_865));
        Assert.Throws<ArgumentOutOfRangeException>(() => ContainerCore.RequirePlaintextLength(-1));
        Assert.Equal(67_108_864, ContainerLimits.MaxPlaintextLength);
        Assert.Equal(67_108_880, ContainerLimits.MaxPayloadLength);
    }

    [Fact]
    public void Header_parse_rejects_oversized_payload_claims_without_any_allocation_sized_by_them()
    {
        var header = Encrypt(new byte[1], DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm)[..96];
        var big = (byte[])header.Clone();

        // Mode 1: P = 64 MiB is accepted (when the total length matches), 64 MiB + 1 is not.
        BinaryPrimitives.WriteUInt64BigEndian(big.AsSpan(88), 67_108_864);
        _ = ContainerHeader.Parse(big, 112L + 67_108_864);
        BinaryPrimitives.WriteUInt64BigEndian(big.AsSpan(88), 67_108_865);
        Assert.Equal(ContainerFormatReason.PayloadLength, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(big, 112L + 67_108_865)).Reason);
        BinaryPrimitives.WriteUInt64BigEndian(big.AsSpan(88), ulong.MaxValue);
        Assert.Equal(ContainerFormatReason.PayloadLength, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(big, 111)).Reason); // 112 + P wraps to 111 in 64 bits
        BinaryPrimitives.WriteUInt64BigEndian(big.AsSpan(88), (1UL << 32) + 1);
        Assert.Equal(ContainerFormatReason.PayloadLength, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(big, 113)).Reason); // equals 1 after a cast to 32 bits

        // Mode 2: P must be a multiple of 16 in 16 .. 64 MiB + 16.
        var h2 = Encrypt(new byte[1], DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm)[..96];
        foreach (var (p, ok) in new (uint, bool)[] { (16, true), (67_108_880, true), (67_108_896, false), (0, false), (8, false), (17, false), (67_108_881, false) })
        {
            BinaryPrimitives.WriteUInt64BigEndian(h2.AsSpan(88), p);
            if (ok)
            {
                _ = ContainerHeader.Parse(h2, 112L + p);
            }
            else
            {
                Assert.Equal(ContainerFormatReason.PayloadLength, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(h2, 112L + p)).Reason);
            }
        }

        // A tiny real input that claims a huge payload is rejected as a total-length mismatch, before any buffer is rented.
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(88), 67_108_864);
        Assert.Equal("format:TotalLength", Outcome(() => DclContainer.Decrypt(Mk, header.Concat(new byte[16]).ToArray())));
    }

    [Fact]
    public void Decrypt_of_input_shorter_than_the_header_is_rejected_as_TooShort()
    {
        Assert.Equal("format:TooShort", Outcome(() => DclContainer.Decrypt(Mk, [])));
        Assert.Equal("format:TooShort", Outcome(() => DclContainer.Decrypt(Mk, new byte[95])));
    }

    // ---- Exhaustive tamper tests ----

    private static (string Name, DclMode Mode, AeadAlgorithm Aead, byte[] Container)[] SmallContainers() => SupportedPairs().Select(c => ($"{c.Mode}/{c.Aead}", c.Mode, c.Aead, Encrypt(Rule(20), c.Mode, c.Aead))).ToArray();

    [Fact]
    public void Every_bit_of_every_header_byte_flipped_is_rejected_with_the_documented_outcome()
    {
        foreach (var (name, mode, _, container) in SmallContainers())
        {
            for (var i = 0; i < 96; i++)
            {
                for (var bit = 0; bit < 8; bit++)
                {
                    var outcome = Outcome(() => DclContainer.Decrypt(Mk, Flip(container, i, (byte)(1 << bit))));
                    var structural = i <= 11 || i >= 88 || (i >= 56 && i < 88 && mode == DclMode.AeadOnly);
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
        foreach (var (_, _, _, container) in SmallContainers())
        {
            for (var i = 0; i < 96; i++)
            {
                var m = Flip(container, i, 0xFF);
                Assert.NotEqual("ok", Outcome(() => DclContainer.Decrypt(Mk, m)));
                var verified = Outcome(() => DclContainer.VerifyAuthentication(Mk, m) ? [] : throw new DecryptionFailedException());
                Assert.NotEqual("ok", verified);
            }
        }
    }

    [Fact]
    public void Truncation_at_every_length_and_one_to_sixteen_trailing_bytes_are_rejected()
    {
        foreach (var (_, _, _, container) in SmallContainers())
        {
            for (var length = 0; length < container.Length; length++)
            {
                var expected = length < 96 ? "format:TooShort" : "format:TotalLength";
                var cut = container[..length];
                Assert.Equal(expected, Outcome(() => DclContainer.Decrypt(Mk, cut)));
                Assert.Throws<ContainerFormatException>(() => DclContainer.VerifyAuthentication(Mk, cut));
            }

            for (var extra = 1; extra <= 16; extra++)
            {
                var longer = container.Concat(new byte[extra]).ToArray();
                Assert.Equal("format:TotalLength", Outcome(() => DclContainer.Decrypt(Mk, longer)));
            }
        }
    }

    [Fact]
    public void Every_tag_and_ciphertext_byte_flipped_fails_authentication()
    {
        foreach (var (_, _, _, container) in SmallContainers())
        {
            for (var i = 96; i < container.Length; i++)
            {
                Assert.Equal("failed", Outcome(() => DclContainer.Decrypt(Mk, Flip(container, i, 0x01))));
                Assert.False(DclContainer.VerifyAuthentication(Mk, Flip(container, i, 0x80)));
            }
        }
    }

    [Fact]
    public void A_wrong_key_fails_authentication_for_single_bit_changes()
    {
        foreach (var (_, _, _, container) in SmallContainers())
        {
            for (var bit = 0; bit < 256; bit += 7)
            {
                var wrong = Flip(Mk, bit / 8, (byte)(1 << (bit % 8)));
                Assert.Equal("failed", Outcome(() => DclContainer.Decrypt(wrong, container)));
                Assert.False(DclContainer.VerifyAuthentication(wrong, container));
            }
        }
    }

    [Fact]
    public void Non_zero_seed_in_mode_1_flags_and_inconsistent_payload_length_are_rejected_as_format_errors()
    {
        var m1 = Encrypt(Rule(20), DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Assert.Equal("format:Seed", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 70, 1))));
        Assert.Equal("format:Flags", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 9, 1))));
        Assert.Equal("format:Flags", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 9, 0x80))));
        Assert.Equal("format:PayloadLength", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 88, 0x80)))); // P = 2^63 + 20
        Assert.Equal("format:PayloadLength", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 92, 0x08)))); // P = 0x08000014 > 64 MiB
        Assert.Equal("format:TotalLength", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 95, 1))));

        var m2 = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Equal("format:PayloadLength", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 95, 1)))); // 17 is not a multiple of 16
        Assert.Equal("format:TotalLength", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 95, 0x10)))); // 0x20 = 32 is valid structurally but does not match the input length
        Assert.Equal("format:GeneratorVersion", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 11, 1)))); // version 5
        Assert.Equal("format:GeneratorVersion", Outcome(() => DclContainer.Decrypt(Mk, Flip(m1, 11, 4)))); // mode 1 with version 4
        Assert.Equal("format:Magic", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 0, 1))));
        Assert.Equal("format:Version", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 5, 1))));
        Assert.Equal("format:Mode", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 6, 1)))); // mode 3
        Assert.Equal("format:AeadId", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 7, 4)))); // id 5
        Assert.Equal("format:KeyScheduleVersion", Outcome(() => DclContainer.Decrypt(Mk, Flip(m2, 8, 3)))); // version 2
    }

    [Fact]
    public void Swapping_the_aead_id_to_another_valid_value_fails_authentication_not_format()
    {
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            var e = Encrypt(Rule(32), mode, AeadAlgorithm.Aes256Gcm);
            var swapped = (byte[])e.Clone();
            swapped[7] = 2;
            Assert.Equal("failed", Outcome(() => DclContainer.Decrypt(Mk, swapped)));
        }
    }

    // ---- Policy ----

    [Fact]
    public void Policy_mismatches_are_format_errors_before_any_key_use()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        var ctx = new ContainerContext { Trace = log.Add };
        var m2 = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var m1c = Encrypt(Rule(20), DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305);

        string Run(byte[] env, DecryptionPolicy policy)
        {
            return Outcome(() => ContainerCore.Decrypt(ctx, Mk, env, policy, CancellationToken.None));
        }

        Assert.Equal("format:PolicyMode", Run(m2, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
        Assert.Equal("format:PolicyMode", Run(m1c, new DecryptionPolicy(allowedModes: [DclMode.DclInsideAead])));
        Assert.Equal("format:PolicyAead", Run(m2, new DecryptionPolicy(allowedAlgorithms: [AeadAlgorithm.ChaCha20Poly1305])));
        Assert.Equal("format:PolicyAead", Run(m1c, new DecryptionPolicy(allowedAlgorithms: [AeadAlgorithm.Aes256Gcm])));
        Assert.Equal("format:PolicyPayloadLength", Run(m2, new DecryptionPolicy(maxPayloadLength: 0)));
        Assert.Empty(log); // no key derivation happened for any of the above

        Assert.Equal("ok", Run(m2, DecryptionPolicy.Default));
        Assert.Equal("ok", Run(m1c, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly], allowedAlgorithms: [AeadAlgorithm.ChaCha20Poly1305])));
        Assert.Throws<ContainerFormatException>(() => DclContainer.VerifyAuthentication(Mk, m2, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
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
        Assert.Throws<ArgumentOutOfRangeException>(() => new DecryptionPolicy(maxPayloadLength: ContainerLimits.MaxPayloadLength + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DecryptionPolicy(maxPayloadLength: -1));
        Assert.Equal([(ushort)4], DecryptionPolicy.Default.AllowedGeneratorVersions);
        Assert.Equal(ContainerLimits.MaxPayloadLength, DecryptionPolicy.Default.MaxPayloadLength);
    }

    // ---- Platform support: no fallback ----

    [Fact]
    public void An_unsupported_algorithm_throws_PlatformNotSupported_and_never_falls_back()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var log = new List<string>();
        var noAes = new ContainerContext { Trace = log.Add, IsSupported = a => a != AeadAlgorithm.Aes256Gcm };
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Encrypt(noAes, Mk, [1], new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None));
        var container = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Decrypt(noAes, Mk, container, DecryptionPolicy.Default, CancellationToken.None));
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Verify(noAes, Mk, container, DecryptionPolicy.Default));
        Assert.Empty(log);

        // The other algorithm still works under the same context: nothing switched automatically.
        var chacha = ContainerCore.Encrypt(noAes, Mk, [1], new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305), null, CancellationToken.None);
        Assert.Equal(2, chacha[7]);
    }

    // ---- Cancellation ----

    [Fact]
    public void A_cancelled_token_stops_encrypt_and_decrypt_with_OperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => DclContainer.Encrypt(Mk, [1, 2, 3], null, cts.Token));
        var container = Encrypt(Rule(20), DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        Assert.Throws<OperationCanceledException>(() => DclContainer.Decrypt(Mk, container, null, cts.Token));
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

        var container = DclContainer.Encrypt(key, plaintext, Dcl2);
        var wrongKey = Seq(32, 0x7E);
        Capture(() => DclContainer.Decrypt(wrongKey, container));
        Capture(() => DclContainer.Decrypt(key, Flip(container, 101, 1)));
        Capture(() => DclContainer.Decrypt(key, Flip(container, 0, 1)));
        Capture(() => DclContainer.Decrypt(key, container[..100]));
        Capture(() => DclContainer.Decrypt(key, container, new DecryptionPolicy(allowedModes: [DclMode.AeadOnly])));
        Capture(() => DclContainer.Decrypt(key[..31], container));
        Capture(() => DclContainer.Encrypt(key[..31], plaintext));
        Capture(() => DclContainer.Encrypt(key, plaintext, new EncryptionOptions((DclMode)9)));
        Capture(() => ContainerCore.Encrypt(new ContainerContext { IsSupported = _ => false }, key, plaintext, Dcl2, null, CancellationToken.None));
        Capture(() => ContainerCore.Encrypt(new ContainerContext { Layer = new ThrowingLayer(key, plaintext) }, key, plaintext, Dcl2, null, CancellationToken.None));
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
        Assert.True(typeof(DclCryptographyException).IsAssignableFrom(typeof(ContainerFormatException)));
        Assert.True(typeof(DclCryptographyException).IsAssignableFrom(typeof(DecryptionFailedException)));
        Assert.Empty(typeof(DecryptionFailedException).GetProperties(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.DeclaredOnly));
        Assert.Equal("Decryption failed.", DecryptionFailedException.ConstantMessage);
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
