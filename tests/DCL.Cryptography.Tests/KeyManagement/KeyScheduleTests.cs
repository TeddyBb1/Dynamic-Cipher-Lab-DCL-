using System.Security.Cryptography;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Tests.Encryption;
using DCL.Cryptography.KeyManagement;

namespace DCL.Cryptography.Tests.KeyManagement;

public sealed class KeyScheduleTests
{
    private static byte[] Seq(int length, int start) => Enumerable.Range(0, length).Select(i => (byte)(start + i)).ToArray();

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static (byte[] KA, byte[] KT, byte[] RoundKeys, byte[] Iv) Derive(byte[] mk, byte[] salt, byte mode, byte aead, int n)
    {
        var ka = new byte[32];
        var kt = new byte[32];
        var rk = new byte[16 * n];
        var iv = new byte[16];
        DclKeySchedule.DeriveAeadKey(mk, salt, mode, aead, ka);
        DclKeySchedule.DeriveTransformKey(mk, salt, kt);
        DclKeySchedule.DeriveRoundKeys(kt, n, rk);
        DclKeySchedule.DeriveIv(kt, n, iv);
        return (ka, kt, rk, iv);
    }

    [Fact]
    public void Constants_match_the_specification()
    {
        Assert.Equal(32, DclKeySchedule.MasterKeyLength);
        Assert.Equal(32, DclKeySchedule.SaltLength);
        Assert.Equal(16, DclKeySchedule.RoundKeyLength);
        Assert.Equal(256, DclKeySchedule.MaxRoundKeys);
    }

    [Fact]
    public void Rfc5869_test_cases_1_to_3_hold_for_the_BCL_HKDF_with_the_embedded_oracle_values()
    {
        Assert.Equal(3, M07Vectors.Rfc.Length);
        foreach (var v in M07Vectors.Rfc)
        {
            var ikm = Hex(v.Ikm);
            var salt = Hex(v.Salt);
            var info = Hex(v.Info);
            var prk = HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt);
            Assert.Equal(v.Prk, Convert.ToHexStringLower(prk));
            Assert.Equal(v.Okm, Convert.ToHexStringLower(HKDF.Expand(HashAlgorithmName.SHA256, prk, v.Length, info)));
            Assert.Equal(v.Okm, Convert.ToHexStringLower(HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, v.Length, salt, info)));
        }
    }

    [Fact]
    public void Rfc5869_test_case_1_literal_from_the_standard()
    {
        var okm = HKDF.DeriveKey(HashAlgorithmName.SHA256, Hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), 42, Hex("000102030405060708090a0b0c"), Hex("f0f1f2f3f4f5f6f7f8f9"));
        Assert.Equal("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", Convert.ToHexStringLower(okm));
    }

    [Fact]
    public void Rfc5869_test_case_3_empty_salt_and_info_literal_from_the_standard()
    {
        var okm = HKDF.DeriveKey(HashAlgorithmName.SHA256, Hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), 42, [], []);
        Assert.Equal("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", Convert.ToHexStringLower(okm));
    }

    [Fact]
    public void Oracle_vectors_for_KA_KT_round_keys_and_IV_match_byte_for_byte()
    {
        Assert.Equal(9, M07Vectors.Schedules.Length);
        foreach (var v in M07Vectors.Schedules)
        {
            var (ka, kt, rk, iv) = Derive(Hex(v.Mk), Hex(v.Salt), (byte)v.Mode, (byte)v.AeadId, v.N);
            Assert.Equal(v.KA, Convert.ToHexStringLower(ka));
            Assert.Equal(v.KT, Convert.ToHexStringLower(kt));
            Assert.Equal(v.RoundKeys, Convert.ToHexStringLower(rk));
            Assert.Equal(v.Iv, Convert.ToHexStringLower(iv));
        }
    }

    [Fact]
    public void Research_section_5_2_vector_starts_with_the_documented_KT_prefix()
    {
        var (_, kt, _, _) = Derive(Seq(32, 0), Seq(32, 0x80), 2, 1, 8);
        Assert.StartsWith("0ff80b0b", Convert.ToHexStringLower(kt), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(8)]
    [InlineData(255)]
    [InlineData(256)]
    public void All_round_keys_are_distinct_and_n_and_k_are_encoded_as_two_bytes(int n)
    {
        var (_, kt, rk, iv) = Derive(Seq(32, 1), Seq(32, 9), 2, 1, n);
        var set = new HashSet<string>();
        for (var k = 0; k < n; k++)
        {
            Assert.True(set.Add(Convert.ToHexStringLower(rk.AsSpan(16 * k, 16))), $"K[{k}] repeats");
        }

        // Explicit info for k = n - 1, independent of the implementation under test.
        var info = new List<byte>("DCL-128/v1/roundkeys"u8.ToArray()) { (byte)((n - 1) >> 8), (byte)(n - 1), (byte)(n >> 8), (byte)n };
        Assert.Equal(24, info.Count);
        Assert.Equal(rk.AsSpan(16 * (n - 1), 16).ToArray(), HKDF.Expand(HashAlgorithmName.SHA256, kt, 16, info.ToArray()));
        var ivInfo = new List<byte>("DCL-128/v1/iv"u8.ToArray()) { (byte)(n >> 8), (byte)n };
        Assert.Equal(iv, HKDF.Expand(HashAlgorithmName.SHA256, kt, 16, ivInfo.ToArray()));
    }

    [Fact]
    public void The_round_key_count_is_bound_into_every_round_key_and_the_iv()
    {
        var kt = Seq(32, 3);
        var a = new byte[16 * 8];
        var b = new byte[16 * 9];
        DclKeySchedule.DeriveRoundKeys(kt, 8, a);
        DclKeySchedule.DeriveRoundKeys(kt, 9, b);
        for (var k = 0; k < 8; k++)
        {
            Assert.NotEqual(a.AsSpan(16 * k, 16).ToArray(), b.AsSpan(16 * k, 16).ToArray());
        }

        var iv8 = new byte[16];
        var iv9 = new byte[16];
        DclKeySchedule.DeriveIv(kt, 8, iv8);
        DclKeySchedule.DeriveIv(kt, 9, iv9);
        Assert.NotEqual(iv8, iv9);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(256)]
    public void Boundary_counts_work(int n)
    {
        var (_, _, rk, _) = Derive(Seq(32, 5), Seq(32, 6), 1, 2, n);
        Assert.Equal(16 * n, rk.Length);
        Assert.Contains(rk, b => b != 0);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(257)]
    [InlineData(-1)]
    public void Counts_outside_1_to_256_are_rejected(int n)
    {
        var kt = new byte[32];
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveRoundKeys(kt, n, new byte[Math.Max(0, 16 * n)]));
        Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveIv(kt, n, new byte[16]));
    }

    [Fact]
    public void Every_single_bit_flip_of_master_key_or_salt_changes_every_output()
    {
        var mk = Seq(32, 0x10);
        var salt = Seq(32, 0x50);
        var (ka0, kt0, rk0, iv0) = Derive(mk, salt, 2, 1, 8);
        for (var bit = 0; bit < 256; bit++)
        {
            var mk1 = (byte[])mk.Clone();
            mk1[bit / 8] ^= (byte)(1 << (bit % 8));
            AssertAllDifferent((ka0, kt0, rk0, iv0), Derive(mk1, salt, 2, 1, 8));
            var salt1 = (byte[])salt.Clone();
            salt1[bit / 8] ^= (byte)(1 << (bit % 8));
            AssertAllDifferent((ka0, kt0, rk0, iv0), Derive(mk, salt1, 2, 1, 8));
        }
    }

    private static void AssertAllDifferent((byte[] KA, byte[] KT, byte[] RK, byte[] Iv) a, (byte[] KA, byte[] KT, byte[] RK, byte[] Iv) b)
    {
        Assert.NotEqual(a.KA, b.KA);
        Assert.NotEqual(a.KT, b.KT);
        Assert.NotEqual(a.Iv, b.Iv);
        for (var k = 0; k < 8; k++)
        {
            Assert.NotEqual(a.RK.AsSpan(16 * k, 16).ToArray(), b.RK.AsSpan(16 * k, 16).ToArray());
        }
    }

    [Fact]
    public void KA_differs_from_KT_and_depends_on_mode_and_aead_id_while_KT_does_not()
    {
        var mk = Seq(32, 1);
        var salt = Seq(32, 2);
        var keys = new Dictionary<string, byte[]>();
        foreach (var mode in new byte[] { 1, 2 })
        {
            foreach (var aead in new byte[] { 1, 2 })
            {
                var (ka, kt, _, _) = Derive(mk, salt, mode, aead, 8);
                Assert.NotEqual(ka, kt);
                keys[$"{mode}/{aead}"] = ka;
                Assert.Equal(Convert.ToHexStringLower(keys.TryGetValue("kt", out var prev) ? prev : kt), Convert.ToHexStringLower(kt));
                keys["kt"] = kt;
            }
        }

        Assert.Equal(4, new[] { "1/1", "1/2", "2/1", "2/2" }.Select(k => Convert.ToHexStringLower(keys[k])).Distinct().Count());
    }

    [Fact]
    public void Wrong_lengths_and_ids_throw_ArgumentException_without_key_bytes_in_the_message()
    {
        var mk = Seq(32, 0xAB);
        var salt = Seq(32, 0xCD);
        var ex = new List<Exception>
        {
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk[..31], salt, 1, 1, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt[..31], 1, 1, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt, 1, 1, new byte[31])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt, 0, 1, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt, 3, 1, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt, 1, 0, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveAeadKey(mk, salt, 1, 3, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveTransformKey(mk.Concat(mk).ToArray(), salt, new byte[32])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveTransformKey(mk, salt, new byte[33])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveRoundKeys(mk[..31], 8, new byte[128])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveRoundKeys(mk, 8, new byte[127])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveIv(mk, 8, new byte[15])),
            Assert.Throws<ArgumentException>(() => DclKeySchedule.DeriveIv(mk[..16], 8, new byte[16])),
        };
        foreach (var e in ex)
        {
            Assert.DoesNotContain("abab", e.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cdcd", e.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("171", e.Message, StringComparison.Ordinal); // 0xAB as decimal
        }
    }

    [Fact]
    public void Schedule_is_deterministic_and_does_not_modify_its_inputs()
    {
        var mk = Seq(32, 7);
        var salt = Seq(32, 8);
        var mkCopy = (byte[])mk.Clone();
        var saltCopy = (byte[])salt.Clone();
        var one = Derive(mk, salt, 2, 2, 8);
        var two = Derive(mk, salt, 2, 2, 8);
        Assert.Equal(one.KA, two.KA);
        Assert.Equal(one.RoundKeys, two.RoundKeys);
        Assert.Equal(mkCopy, mk);
        Assert.Equal(saltCopy, salt);
    }

    [Fact]
    public void Library_exposes_no_public_key_schedule_type()
    {
        Assert.False(typeof(DclKeySchedule).IsPublic);
        Assert.DoesNotContain(typeof(DclContainer).Assembly.GetExportedTypes(), t => t.Namespace == "DCL.Cryptography.KeyManagement");
    }
}
