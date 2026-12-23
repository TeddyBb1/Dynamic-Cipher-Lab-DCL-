using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// M10 measurement (gated): time of <c>DclCbcEngine.DecryptBlocks</c> on a 10 MiB payload for 1 to <c>ProcessorCount</c> workers, and of one
/// MixColumns call on the vector, scalar and reference paths (changing state). Run with DCL_RUN_M10_SWEEP=1 and DCL_M10_OUT=&lt;new csv&gt; in Release.
/// </summary>
public sealed class M10WorkerSweep
{
    [Fact]
    public void Sweep()
    {
        var output = Environment.GetEnvironmentVariable("DCL_M10_OUT");
        Assert.SkipWhen(Environment.GetEnvironmentVariable("DCL_RUN_M10_SWEEP") != "1" || output is null, "Set DCL_RUN_M10_SWEEP=1 and DCL_M10_OUT to run the M10 worker sweep.");
        Assert.False(File.Exists(output), "the output exists");
        var lines = new List<string> { $"# logical processors {Environment.ProcessorCount}; vector path {MixColumnsGf256Transformation.VectorPath}", "measurement,workers,reps,median_ms,min_ms,max_ms,ns_per_block" };

        using var pipeline = ExperimentalTransformationPipeline.Create(CipherProfileGeneratorV4.Generate(SHA256.HashData("DCL-M10/sweep"u8)), RandomNumberGenerator.GetBytes(128));
        var iv = RandomNumberGenerator.GetBytes(16);
        var payload = RandomNumberGenerator.GetBytes(10 << 20);
        var destination = new byte[payload.Length];
        var blocks = payload.Length / 16;
        foreach (var workers in Enumerable.Range(1, Environment.ProcessorCount))
        {
            Row(lines, "decrypt_blocks_10MiB", workers, 5, blocks, () => DclCbcEngine.DecryptBlocks(pipeline, iv, payload, destination, CancellationToken.None, null, workers));
        }

        // Small payloads (sequential path) through the container and directly, to separate fixed cost, CBC loop and padding removal.
        var key = RandomNumberGenerator.GetBytes(32);
        var dcl = new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        foreach (var size in new[] { 0, 16 << 10, 64 << 10, 128 << 10, 192 << 10, 256 << 10 })
        {
            var plain = RandomNumberGenerator.GetBytes(size);
            var c = DclContainer.Encrypt(key, plain, dcl, TestContext.Current.CancellationToken);
            Row(lines, $"container_encrypt_{size}", 0, 21, Math.Max(1, (size / 16) + 1), () => DclContainer.Encrypt(key, plain, dcl, TestContext.Current.CancellationToken));
            Row(lines, $"container_decrypt_{size}", 0, 21, Math.Max(1, (size / 16) + 1), () => DclContainer.Decrypt(key, c, cancellationToken: TestContext.Current.CancellationToken));
            var small = payload.AsSpan(0, size + 16).ToArray();
            var dest = new byte[small.Length];
            Row(lines, $"decrypt_blocks_{size}", 1, 21, small.Length / 16, () => DclCbcEngine.DecryptBlocks(pipeline, iv, small, dest, CancellationToken.None, null, 1));
            var enc = new byte[DclCbcEngine.PaddedLength(plain.Length)];
            Row(lines, $"encrypt_blocks_{size}", 1, 21, enc.Length / 16, () => DclCbcEngine.Encrypt(pipeline, iv, plain, enc, CancellationToken.None));
        }

        var m = new byte[] { 2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2 };
        var mix = new MixColumnsGf256Transformation(m);
        var state = RandomNumberGenerator.GetBytes(16);
        const int Calls = 200_000;
        Row(lines, "mixcolumns_vector_or_default", 1, 7, Calls, () => { for (var i = 0; i < Calls; i++) { state[i & 15] ^= (byte)i; mix.Forward(state); } });
        Row(lines, "mixcolumns_scalar", 1, 7, Calls, () => { for (var i = 0; i < Calls; i++) { state[i & 15] ^= (byte)i; mix.ForwardScalar(state); } });
        Row(lines, "mixcolumns_reference_gf256_multiply", 1, 7, Calls / 10, () => { for (var i = 0; i < Calls / 10; i++) { state[i & 15] ^= (byte)i; MixColumnsGf256Transformation.ApplyReference(state, m); } });
        var block = RandomNumberGenerator.GetBytes(16);
        Row(lines, "pipeline_forward", 1, 7, 20_000, () => { for (var i = 0; i < 20_000; i++) { block[i & 15] ^= (byte)i; pipeline.Forward(block); } });
        Row(lines, "pipeline_inverse", 1, 7, 20_000, () => { for (var i = 0; i < 20_000; i++) { block[i & 15] ^= (byte)i; pipeline.Inverse(block); } });
        File.WriteAllLines(output!, lines);
    }

    private static void Row(List<string> lines, string name, int workers, int reps, long units, Action action)
    {
        action();
        var ms = new double[reps];
        for (var i = 0; i < reps; i++)
        {
            var t = Stopwatch.GetTimestamp();
            action();
            ms[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
        }

        Array.Sort(ms);
        var median = ms[reps / 2];
        lines.Add(string.Create(CultureInfo.InvariantCulture, $"{name},{workers},{reps},{median:F4},{ms[0]:F4},{ms[^1]:F4},{median * 1e6 / units:F1}"));
    }
}
