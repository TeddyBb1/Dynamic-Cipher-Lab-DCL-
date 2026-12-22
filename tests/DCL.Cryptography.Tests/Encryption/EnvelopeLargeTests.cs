#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using System.Diagnostics;
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// 10 MiB round trips. The two AEAD-only ones (cheap: a single AEAD pass) and the cancellation test run in the default suite;
/// the two DCL-layer ones are slow by design (16-byte blocks through 40 transformations each) and need DCL_RUN_M07_LARGE=1.
/// </summary>
public sealed class EnvelopeLargeTests
{
    private const string Skip = "Set DCL_RUN_M07_LARGE=1 to run the 10 MiB DCL-layer M07 tests.";

    private static bool Enabled => Environment.GetEnvironmentVariable("DCL_RUN_M07_LARGE") == "1";

    [Theory]
    [InlineData(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm, false)]
    [InlineData(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305, false)]
    [InlineData(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm, true)]
    [InlineData(DclMode.DclInsideAead, AeadAlgorithm.ChaCha20Poly1305, true)]
    public void Ten_mebibyte_round_trip(DclMode mode, AeadAlgorithm aead, bool slow)
    {
        Assert.SkipUnless(!slow || Enabled, Skip);
        SkipUnlessSupported(aead);
        var pt = Random(10 * 1024 * 1024);
        var sw = Stopwatch.StartNew();
        var envelope = DclEnvelope.Encrypt(MasterKey, pt, new EncryptionOptions(mode, aead));
        var encrypt = sw.Elapsed;
        sw.Restart();
        var back = DclEnvelope.Decrypt(MasterKey, envelope);
        var decrypt = sw.Elapsed;
        Assert.True(pt.AsSpan().SequenceEqual(back));
        Assert.Equal(106 + (mode == DclMode.AeadOnly ? pt.Length : pt.Length + 16), envelope.Length);
        TestContext.Current.SendDiagnosticMessage($"10 MiB {mode}/{aead}: encrypt {encrypt.TotalSeconds:F2} s, decrypt {decrypt.TotalSeconds:F2} s");
    }

    [Fact]
    public void Cancellation_of_a_ten_mebibyte_encryption_leaves_no_output_and_no_secret_in_the_scratch_buffer()
    {
        var plaintext = Random(10 * 1024 * 1024);
        var scratch = new List<byte[]>();
        var context = new EnvelopeContext { ScratchObserver = scratch.Add };
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        byte[]? output = null;
        var sw = Stopwatch.StartNew();
        Assert.Throws<OperationCanceledException>(() => output = EnvelopeCore.Encrypt(context, MasterKey, plaintext, EncryptionOptions.Default, null, cts.Token));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), "cancellation must be prompt, not after the whole 10 MiB");
        Assert.Null(output); // no envelope was produced
        Assert.Single(scratch);
        Assert.All(scratch[0], b => Assert.Equal(0, b)); // the padded-plaintext scratch buffer holds no partial ciphertext or plaintext
    }
}
