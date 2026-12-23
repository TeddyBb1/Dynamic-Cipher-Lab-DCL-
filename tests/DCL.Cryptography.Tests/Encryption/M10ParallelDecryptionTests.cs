using System.Security.Cryptography;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>M10: parallel CBC decryption gives exactly the sequential result for every worker count, keeps cancellation and failure behaviour.</summary>
public sealed class M10ParallelDecryptionTests
{
    private static (ExperimentalTransformationPipeline Pipeline, byte[] Iv) Pipeline(int seed)
    {
        var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData(BitConverter.GetBytes(seed)));
        var keys = new byte[16 * 8];
        for (var i = 0; i < 8; i++)
        {
            SHA256.HashData(BitConverter.GetBytes((seed * 100) + i)).AsSpan(0, 16).CopyTo(keys.AsSpan(16 * i));
        }

        return (ExperimentalTransformationPipeline.Create(profile, keys), SHA256.HashData(BitConverter.GetBytes(-seed))[..16]);
    }

    private static byte[] Data(int length, int seed)
    {
        var data = new byte[length];
        for (var off = 0; off < length; off += 32)
        {
            var h = SHA256.HashData(BitConverter.GetBytes((seed * 1_000_003L) + off));
            h.AsSpan(0, Math.Min(32, length - off)).CopyTo(data.AsSpan(off));
        }

        return data;
    }

    public static TheoryData<int> BlockCounts() =>
    [
        1, 2, DclCbcEngine.ParallelMinBlocks - 1, DclCbcEngine.ParallelMinBlocks, DclCbcEngine.ParallelMinBlocks + 1,
        (5 * DclCbcEngine.ChunkBlocks) + 7, (17 * DclCbcEngine.ChunkBlocks) - 1, 40 * DclCbcEngine.ChunkBlocks,
    ];

    [Theory]
    [MemberData(nameof(BlockCounts))]
    public void Every_worker_count_gives_the_sequential_bytes_and_the_original_plaintext(int blocks)
    {
        var (pipeline, iv) = Pipeline(blocks);
        using (pipeline)
        {
            var plaintext = Data((blocks * 16) - 16 + 3, blocks); // a partial last block: padding fills it
            var payload = new byte[DclCbcEngine.PaddedLength(plaintext.Length)];
            Assert.Equal(blocks * 16, payload.Length);
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None);

            var sequential = new byte[payload.Length];
            var seqPoints = new List<int>();
            DclCbcEngine.DecryptBlocks(pipeline, iv, payload, sequential, CancellationToken.None, seqPoints.Add, workers: 1);
            Assert.Equal(plaintext.Length, DclCbcEngine.RemovePadding(sequential));
            Assert.Equal(plaintext, sequential[..plaintext.Length]);
            foreach (var workers in new[] { 0, 2, 3, 4, 8, 16 })
            {
                var parallel = new byte[payload.Length];
                var points = new List<int>();
                var released = new List<byte[]>();
                DclCbcEngine.DecryptBlocks(pipeline, iv, payload, parallel, CancellationToken.None, points.Add, workers, released.Add);
                Assert.Equal(sequential, parallel);
                Assert.Equal(seqPoints, points); // cancellation points: same indices, same order
                var expectedBuffers = blocks < DclCbcEngine.ParallelMinBlocks ? 0 : Math.Min(workers == 0 ? DclCbcEngine.DefaultWorkers : workers, (blocks + DclCbcEngine.ChunkBlocks - 1) / DclCbcEngine.ChunkBlocks);
                Assert.Equal(expectedBuffers, released.Count); // bounded: one private buffer per worker, at most
                Assert.All(released, r => Assert.DoesNotContain(r, x => x != 0)); // zeroed before release
            }
        }
    }

    [Fact]
    public void The_largest_payload_decrypts_identically_in_parallel_and_sequentially()
    {
        var (pipeline, iv) = Pipeline(64);
        using (pipeline)
        {
            var plaintext = Data(64 * 1024 * 1024, 7);
            var payload = new byte[DclCbcEngine.PaddedLength(plaintext.Length)];
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, CancellationToken.None);
            var a = new byte[payload.Length];
            var b = new byte[payload.Length];
            DclCbcEngine.DecryptBlocks(pipeline, iv, payload, a, CancellationToken.None, null, workers: 1);
            DclCbcEngine.DecryptBlocks(pipeline, iv, payload, b, CancellationToken.None, null, workers: 0);
            Assert.Equal(SHA256.HashData(a), SHA256.HashData(b));
            Assert.Equal(plaintext.Length, DclCbcEngine.RemovePadding(b));
            Assert.Equal(SHA256.HashData(plaintext), SHA256.HashData(b.AsSpan(0, plaintext.Length)));
        }
    }

    [Fact]
    public void Cancellation_and_failure_on_the_parallel_path_leave_a_zeroed_destination_and_the_sequential_exception_types()
    {
        var (pipeline, iv) = Pipeline(3);
        var payload = Data(20 * DclCbcEngine.ChunkBlocks * 16, 3);
        using var cts = new CancellationTokenSource();
        var destination = new byte[payload.Length];
        var released = new List<byte[]>();
        Assert.Throws<OperationCanceledException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, payload, destination, cts.Token, i =>
        {
            if (i == 9 * DclCbcEngine.ChunkBlocks)
            {
                cts.Cancel();
            }
        }, workers: 4, released.Add));
        Assert.DoesNotContain(destination, b => b != 0);
        Assert.Equal(4, released.Count);
        Assert.All(released, r => Assert.DoesNotContain(r, x => x != 0));

        pipeline.Dispose();
        Array.Fill(destination, (byte)0xAA);
        released.Clear();
        Assert.Throws<ObjectDisposedException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, payload, destination, CancellationToken.None, null, workers: 4, released.Add));
        Assert.DoesNotContain(destination, b => b != 0);
        Assert.Equal(4, released.Count);
        Assert.All(released, r => Assert.DoesNotContain(r, x => x != 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => DclCbcEngine.DecryptBlocks(pipeline, iv, payload, destination, CancellationToken.None, null, workers: -1));
    }

    [Fact]
    public void Containers_written_before_M10_still_decrypt_in_parallel_and_a_forged_one_releases_nothing()
    {
        // The M08 canonical vectors (mode 2 included) are checked by ContainerVectorTests; here a large mode 2 container goes through the parallel path.
        var key = SHA256.HashData("DCL-M10/key"u8);
        var plaintext = Data((3 << 20) + 5, 11);
        var container = DclContainer.Encrypt(key, plaintext, new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), TestContext.Current.CancellationToken);
        Assert.Equal(plaintext, DclContainer.Decrypt(key, container, cancellationToken: TestContext.Current.CancellationToken));
        container[^1] ^= 1;
        Assert.Throws<DecryptionFailedException>(() => DclContainer.Decrypt(key, container, cancellationToken: TestContext.Current.CancellationToken));
    }
}
