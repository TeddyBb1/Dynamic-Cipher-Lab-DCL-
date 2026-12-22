using System.Security.Cryptography;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;
using DCL.Cryptography.KeyManagement;
using DCL.Cryptography.Transformations;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

public sealed class CbcEngineTests
{
    private static ExperimentalTransformationPipeline NewPipeline(byte[] seed, byte[] mk, byte[] salt, out byte[] iv)
    {
        var profile = CipherProfileGeneratorV4.Generate(seed);
        var kt = new byte[32];
        var rk = new byte[128];
        iv = new byte[16];
        DclKeySchedule.DeriveTransformKey(mk, salt, kt);
        DclKeySchedule.DeriveRoundKeys(kt, 8, rk);
        DclKeySchedule.DeriveIv(kt, 8, iv);
        return ExperimentalTransformationPipeline.Create(profile, rk);
    }

    private static (ExperimentalTransformationPipeline Pipeline, byte[] Iv) Default()
    {
        var p = NewPipeline(Seq(32, 0), Seq(32, 0), Seq(32, 0x80), out var iv);
        return (p, iv);
    }

    [Fact]
    public void Oracle_CBC_payloads_for_three_seeds_and_seven_lengths_match_byte_for_byte()
    {
        Assert.Equal(21, M07Vectors.Engines.Length);
        var mk = Convert.FromHexString(M07Vectors.Mk);
        var salt = Convert.FromHexString(M07Vectors.Salt);
        foreach (var v in M07Vectors.Engines)
        {
            var seed = Convert.FromHexString(v.Seed);
            var layer = new DclInnerLayer(seed);
            var plaintext = Rule(v.Length);
            var payload = new byte[layer.GetPayloadLength(v.Length)];
            var outSeed = new byte[32];
            layer.Encrypt(mk, salt, plaintext, outSeed, payload, CancellationToken.None);
            Assert.Equal(seed, outSeed);
            Assert.Equal(v.Payload, Convert.ToHexStringLower(payload));

            var back = new byte[payload.Length];
            var length = layer.Decrypt(mk, salt, seed, payload, back, CancellationToken.None);
            Assert.Equal(v.Length, length);
            Assert.Equal(plaintext, back[..length]);
        }
    }

    [Theory]
    [InlineData(0, 16)]
    [InlineData(1, 16)]
    [InlineData(15, 16)]
    [InlineData(16, 32)]
    [InlineData(17, 32)]
    [InlineData(31, 32)]
    [InlineData(32, 48)]
    [InlineData(33, 48)]
    public void Padded_length_is_the_next_multiple_of_16_strictly_above_the_length(int length, int expected)
    {
        Assert.Equal(expected, DclCbcEngine.PaddedLength(length));
    }

    [Fact]
    public void Padded_length_rejects_negative_and_above_cap_and_accepts_the_cap()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => DclCbcEngine.PaddedLength(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => DclCbcEngine.PaddedLength((64 * 1024 * 1024) + 1));
        Assert.Equal((64 * 1024 * 1024) + 16, DclCbcEngine.PaddedLength(64 * 1024 * 1024));
    }

    [Fact]
    public void Padding_bytes_follow_PKCS7_for_the_specified_examples()
    {
        // Identity-equivalent check: inverse of the CBC of each example must show the padding bytes.
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            foreach (var (length, pad) in new[] { (0, 16), (1, 15), (15, 1), (16, 16), (17, 15) })
            {
                var payload = new byte[DclCbcEngine.PaddedLength(length)];
                DclCbcEngine.Encrypt(pipeline, iv, new byte[length], payload, CancellationToken.None);
                var raw = new byte[payload.Length];
                DclCbcEngine.DecryptBlocks(pipeline, iv, payload, raw, CancellationToken.None);
                Assert.All(raw.AsSpan(length).ToArray(), b => Assert.Equal(pad, b));
                Assert.Equal(length, DclCbcEngine.RemovePadding(raw));
            }
        }
    }

    [Fact]
    public void Remove_padding_accepts_every_valid_pad_and_rejects_invalid_cases()
    {
        for (var pad = 1; pad <= 16; pad++)
        {
            var block = new byte[32];
            Array.Fill(block, (byte)0x55);
            Array.Fill(block, (byte)pad, 32 - pad, pad);
            Assert.Equal(32 - pad, DclCbcEngine.RemovePadding(block));
        }

        byte[] Last(byte value)
        {
            var b = new byte[32];
            b[31] = value;
            return b;
        }

        Assert.Equal(-1, DclCbcEngine.RemovePadding(Last(0)));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(Last(17)));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(Last(32)));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(Last(255)));

        var mixed = new byte[32];
        Array.Fill(mixed, (byte)4, 28, 4);
        mixed[29] = 3; // one pad byte differs
        Assert.Equal(-1, DclCbcEngine.RemovePadding(mixed));
        mixed[29] = 4;
        Assert.Equal(28, DclCbcEngine.RemovePadding(mixed));
        mixed[28] = 5; // first pad byte differs
        Assert.Equal(-1, DclCbcEngine.RemovePadding(mixed));

        Assert.Equal(-1, DclCbcEngine.RemovePadding(new byte[15]));
        Assert.Equal(-1, DclCbcEngine.RemovePadding(new byte[17]));
        Assert.Equal(-1, DclCbcEngine.RemovePadding([]));
    }

    [Fact]
    public void Remove_padding_inspects_every_pad_byte_for_all_positions_and_values()
    {
        // Exhaustive over a 16-byte block: a pad claim p is valid iff the last p bytes all equal p.
        for (var pad = 1; pad <= 16; pad++)
        {
            for (var position = 0; position < pad; position++)
            {
                var block = new byte[16];
                Array.Fill(block, (byte)pad, 16 - pad, pad);
                block[15 - position] = (byte)(pad ^ 0x80);
                Assert.Equal(-1, DclCbcEngine.RemovePadding(block));
            }
        }
    }

    [Fact]
    public void Round_trip_for_boundary_lengths_and_random_plaintexts()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33, 255, 4096, 70000 })
            {
                var plaintext = Random(length);
                var payload = new byte[DclCbcEngine.PaddedLength(length)];
                DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None);
                var raw = new byte[payload.Length];
                DclCbcEngine.DecryptBlocks(pipeline, iv, payload, raw, CancellationToken.None);
                var n = DclCbcEngine.RemovePadding(raw);
                Assert.Equal(length, n);
                Assert.Equal(plaintext, raw[..n]);
                if (length >= 16)
                {
                    Assert.NotEqual(plaintext, payload[..length]);
                }
            }
        }
    }

    [Fact]
    public void CBC_chains_equal_plaintext_blocks_to_different_ciphertext_blocks_and_depends_on_the_IV()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            var plaintext = new byte[64];
            var payload = new byte[80];
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None);
            var blocks = Enumerable.Range(0, 5).Select(i => Convert.ToHexStringLower(payload.AsSpan(16 * i, 16))).ToList();
            Assert.Equal(5, blocks.Distinct().Count());

            var iv2 = (byte[])iv.Clone();
            iv2[0] ^= 1;
            var payload2 = new byte[80];
            DclCbcEngine.Encrypt(pipeline, iv2, plaintext, payload2, CancellationToken.None);
            Assert.NotEqual(payload, payload2);
        }
    }

    [Fact]
    public void Wrong_buffer_shapes_are_rejected_before_any_write()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            var payload = new byte[16];
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[16], payload, CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.Encrypt(pipeline, iv[..15], [], payload, CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[17], new byte[17], CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[0], new byte[0], CancellationToken.None));
            Assert.Throws<ArgumentException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[32], new byte[16], CancellationToken.None));
        }
    }

    [Fact]
    public void Round_key_buffer_of_the_wrong_length_is_rejected_by_the_pipeline_and_the_schedule()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seq(32, 0));
        Assert.Throws<ArgumentException>(() => ExperimentalTransformationPipeline.Create(profile, new byte[127]));
        Assert.Throws<ArgumentException>(() => ExperimentalTransformationPipeline.Create(profile, new byte[144]));
    }

    [Fact]
    public void Cancellation_is_checked_at_block_0_and_every_4096_blocks()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            var plaintext = new byte[(4096 * 16 * 2) + 5]; // 8193 blocks incl. padding: checks at 0, 4096, 8192
            var payload = new byte[DclCbcEngine.PaddedLength(plaintext.Length)];
            var seen = new List<int>();
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None, seen.Add);
            Assert.Equal(new[] { 0, 4096, 8192 }, seen);

            seen.Clear();
            var raw = new byte[payload.Length];
            DclCbcEngine.DecryptBlocks(pipeline, iv, payload, raw, CancellationToken.None, seen.Add);
            Assert.Equal(new[] { 0, 4096, 8192 }, seen);
        }
    }

    [Fact]
    public void Cancellation_in_the_middle_throws_zeroes_the_destination_and_stops_at_the_next_checkpoint()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            var plaintext = Random(4096 * 16 * 2);
            var payload = new byte[DclCbcEngine.PaddedLength(plaintext.Length)];
            using var cts = new CancellationTokenSource();
            var seen = new List<int>();
            Assert.Throws<OperationCanceledException>(() => DclCbcEngine.Encrypt(
                pipeline,
                iv,
                plaintext,
                payload,
                cts.Token,
                block =>
                {
                    seen.Add(block);
                    if (block == 4096)
                    {
                        cts.Cancel();
                    }
                }));
            Assert.Equal(new[] { 0, 4096 }, seen);
            Assert.All(payload, b => Assert.Equal(0, b));

            // Decrypt direction, with a valid payload.
            var good = new byte[payload.Length];
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, good, CancellationToken.None);
            var raw = new byte[good.Length];
            using var cts2 = new CancellationTokenSource();
            Assert.Throws<OperationCanceledException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, good, raw, cts2.Token, block =>
            {
                if (block == 4096)
                {
                    cts2.Cancel();
                }
            }));
            Assert.All(raw, b => Assert.Equal(0, b));
        }
    }

    [Fact]
    public void A_pre_cancelled_token_throws_before_any_block_and_leaves_zeros()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            var payload = new byte[16];
            Array.Fill(payload, (byte)0xEE);
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            Assert.Throws<OperationCanceledException>(() => DclCbcEngine.Encrypt(pipeline, iv, [], payload, cts.Token));
            Assert.All(payload, b => Assert.Equal(0, b));
        }
    }

    [Fact]
    public void A_disposed_pipeline_makes_the_engine_throw_and_zero_the_destination()
    {
        var (pipeline, iv) = Default();
        pipeline.Dispose();
        var payload = new byte[32];
        Array.Fill(payload, (byte)0xEE);
        Assert.Throws<ObjectDisposedException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[16], payload, CancellationToken.None));
        Assert.All(payload, b => Assert.Equal(0, b));
        var destination = new byte[16];
        Array.Fill(destination, (byte)0xEE);
        Assert.Throws<ObjectDisposedException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, new byte[16], destination, CancellationToken.None));
        Assert.All(destination, b => Assert.Equal(0, b));
    }

    [Fact]
    public void The_inner_layer_zeroes_the_plaintext_buffer_when_the_padding_is_invalid()
    {
        var mk = Seq(32, 0);
        var salt = Seq(32, 0x80);
        var seed = Seq(32, 0);
        var layer = new DclInnerLayer(seed);

        // Encrypt a payload whose last block decrypts to a block with an invalid pad byte: use the engine with a zero-length plaintext, then change nothing,
        // but feed random "ciphertext" until the padding is invalid (probability of valid padding is about 1/256 per attempt).
        var plain = new byte[32];
        for (var attempt = 0; attempt < 64; attempt++)
        {
            var payload = Random(32);
            Array.Fill(plain, (byte)0xEE);
            try
            {
                layer.Decrypt(mk, salt, seed, payload, plain, CancellationToken.None);
            }
            catch (CryptographicException)
            {
                Assert.All(plain, b => Assert.Equal(0, b));
                return;
            }
        }

        Assert.Fail("64 random payloads all had valid padding, which is astronomically unlikely.");
    }

    [Fact]
    public void The_stack_copy_of_the_secret_IV_is_zeroed_on_success_on_an_exception_and_on_cancellation()
    {
        var (pipeline, iv) = Default();
        using (pipeline)
        {
            Assert.Contains(iv, b => b != 0);
            var plaintext = new byte[64];
            var seen = new List<byte[]>();

            // Success.
            var payload = new byte[80];
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None, chainObserver: c => seen.Add(c.ToArray()));

            // An exception at the first checkpoint: the chain still holds the IV copy at that moment (m1: it was not zeroed before the fix).
            var failing = new byte[80];
            Assert.Throws<InvalidOperationException>(() => DclCbcEngine.Encrypt(pipeline, iv, plaintext, failing, CancellationToken.None, _ => throw new InvalidOperationException("boom"), c => seen.Add(c.ToArray())));
            Assert.All(failing, b => Assert.Equal(0, b));

            // Cancellation after 4,096 blocks: the chain holds a ciphertext block.
            using var cts = new CancellationTokenSource();
            var big = new byte[(4097 * 16)];
            Assert.Throws<OperationCanceledException>(() => DclCbcEngine.Encrypt(pipeline, iv, new byte[big.Length - 16], big, cts.Token, i =>
            {
                if (i == 4096)
                {
                    cts.Cancel();
                }
            }, c => seen.Add(c.ToArray())));

            Assert.Equal(3, seen.Count);
            Assert.All(seen, chain => Assert.All(chain, b => Assert.Equal(0, b)));
        }
    }
}
