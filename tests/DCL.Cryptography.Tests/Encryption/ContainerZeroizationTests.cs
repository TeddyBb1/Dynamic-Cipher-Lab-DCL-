#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>Zeroization of the scratch buffers (pooled arrays) on success and failure, observed through the internal <see cref="ContainerContext.ScratchObserver"/> seam.</summary>
public sealed class ContainerZeroizationTests
{
    private static readonly byte[] Mk = MasterKey;

    private static ContainerContext Observe(List<byte[]> buffers) => new() { ScratchObserver = buffers.Add };

    private static void AssertAllZero(List<byte[]> buffers)
    {
        Assert.NotEmpty(buffers);
        foreach (var buffer in buffers)
        {
            Assert.All(buffer, b => Assert.Equal(0, b));
        }
    }

    [Theory]
    [InlineData(DclMode.AeadOnly)]
    [InlineData(DclMode.DclInsideAead)]
    public void Scratch_buffers_are_zero_after_a_successful_decrypt_and_verify(DclMode mode)
    {
        var container = DclContainer.Encrypt(Mk, Random(300), new EncryptionOptions(mode, AeadAlgorithm.Aes256Gcm));
        var buffers = new List<byte[]>();
        Assert.Equal(300, ContainerCore.Decrypt(Observe(buffers), Mk, container, DecryptionPolicy.Default, CancellationToken.None).Length);
        Assert.Equal(2, buffers.Count);
        AssertAllZero(buffers);

        buffers.Clear();
        Assert.True(ContainerCore.Verify(Observe(buffers), Mk, container, DecryptionPolicy.Default));
        Assert.Single(buffers);
        AssertAllZero(buffers);
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void The_AEAD_output_buffer_is_zero_after_a_tag_failure(AeadAlgorithm aead)
    {
        SkipUnlessSupported(aead);
        var container = DclContainer.Encrypt(Mk, Random(300), new EncryptionOptions(DclMode.DclInsideAead, aead));
        var buffers = new List<byte[]>();
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(Observe(buffers), Mk, Flip(container, 100, 1), DecryptionPolicy.Default, CancellationToken.None));
        AssertAllZero(buffers);

        buffers.Clear();
        Assert.False(ContainerCore.Verify(Observe(buffers), Mk, Flip(container, container.Length - 1, 1), DecryptionPolicy.Default));
        AssertAllZero(buffers);
    }

    [Fact]
    public void The_authenticated_payload_and_work_buffers_are_zero_after_a_post_authentication_padding_failure()
    {
        var faulty = ContainerCore.Encrypt(new ContainerContext { Layer = IdentityInnerLayer.Instance, FixedSalt = new byte[32], FixedNonce = new byte[12] }, Mk, Enumerable.Repeat((byte)0x77, 32).ToArray(), Dcl2, null, CancellationToken.None);
        var buffers = new List<byte[]>();
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(Observe(buffers), Mk, faulty, DecryptionPolicy.Default, CancellationToken.None));
        AssertAllZero(buffers);
    }

    [Fact]
    public void Scratch_buffers_are_zero_after_a_cancelled_decrypt_and_after_encrypt_success_and_failure()
    {
        var container = DclContainer.Encrypt(Mk, Random(64), Dcl2);
        var buffers = new List<byte[]>();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => ContainerCore.Decrypt(Observe(buffers), Mk, container, DecryptionPolicy.Default, cts.Token));
        Assert.Empty(buffers); // cancelled before any buffer was rented

        buffers.Clear();
        var seen = ContainerCore.Encrypt(Observe(buffers), Mk, Random(300), Dcl2, null, CancellationToken.None);
        Assert.NotEmpty(seen);
        AssertAllZero(buffers); // the payload (padded plaintext) buffer

        buffers.Clear();
        var throwing = new ContainerContext { ScratchObserver = buffers.Add, Layer = new PlaintextWritingFailingLayer() };
        Assert.Throws<InvalidOperationException>(() => ContainerCore.Encrypt(throwing, Mk, Random(300), Dcl2, null, CancellationToken.None));
        AssertAllZero(buffers);
    }

    private sealed class PlaintextWritingFailingLayer : IInnerLayer
    {
        public int GetPayloadLength(int plaintextLength) => 304;

        public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
        {
            payload.Fill(0xEE);
            throw new InvalidOperationException("boom");
        }

        public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken) => 0;
    }

    [Fact]
    public void The_returned_plaintext_is_a_separate_exact_size_array_owned_by_the_caller()
    {
        var pt = Random(50);
        var container = DclContainer.Encrypt(Mk, pt, Dcl2);
        var a = DclContainer.Decrypt(Mk, container);
        var b = DclContainer.Decrypt(Mk, container);
        Assert.Equal(50, a.Length);
        Assert.NotSame(a, b);
        Array.Clear(a);
        Assert.Equal(pt, b);
    }

    [Fact]
    public void The_master_key_argument_is_not_modified_and_no_public_type_holds_a_byte_array_field()
    {
        var key = (byte[])Mk.Clone();
        var container = DclContainer.Encrypt(key, Random(20), Dcl2);
        _ = DclContainer.Decrypt(key, container);
        Assert.Equal(Mk, key);

        foreach (var type in typeof(DclContainer).Assembly.GetExportedTypes().Where(t => t.Namespace == "DCL.Cryptography.Encryption"))
        {
            var fields = type.GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public);
            Assert.DoesNotContain(fields, f => f.FieldType == typeof(byte[]));
        }
    }

    // ---- Failure-point and release-point observation (m6/T6): the views are inspected BEFORE the pool could clear them ----

    private sealed class Points
    {
        public List<(string Point, bool AllZero, int Length)> Seen { get; } = [];

        public ContainerContext Context(IInnerLayer? layer = null, List<byte[]>? scratch = null) => new()
        {
            Layer = layer,
            ScratchObserver = scratch is null ? null : scratch.Add,
            BufferObserver = (point, buffer) => Seen.Add((point, !buffer.ContainsAnyExcept((byte)0), buffer.Length)),
        };

        public IEnumerable<(string Point, bool AllZero, int Length)> At(string point) => Seen.Where(s => s.Point == point);

        public void AssertZeroAt(string point)
        {
            var hits = At(point).ToList();
            Assert.NotEmpty(hits);
            Assert.All(hits, h => Assert.True(h.AllZero, $"{point} was not zero when observed"));
        }
    }

    [Theory]
    [InlineData(DclMode.AeadOnly, 300)]
    [InlineData(DclMode.DclInsideAead, 300)]
    [InlineData(DclMode.AeadOnly, 4096)] // M10: a rented buffer of exactly the plaintext length is still released to the pool, never handed over
    public void Release_points_see_explicitly_zeroed_buffers_on_decrypt_verify_and_encrypt(DclMode mode, int size)
    {
        var points = new Points();
        var container = ContainerCore.Encrypt(points.Context(), Mk, Random(size), new EncryptionOptions(mode, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        points.AssertZeroAt("Encrypt.Release.payload");

        Assert.Equal(size, ContainerCore.Decrypt(points.Context(), Mk, container, DecryptionPolicy.Default, CancellationToken.None).Length);
        points.AssertZeroAt("Decrypt.Release.payload");
        points.AssertZeroAt("Decrypt.Release.work");

        Assert.True(ContainerCore.Verify(points.Context(), Mk, container, DecryptionPolicy.Default));
        points.AssertZeroAt("Verify.Release.scratch");
    }

    [Theory]
    [InlineData(AeadAlgorithm.Aes256Gcm)]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
    public void A_tag_failure_zeroes_the_payload_at_the_failure_point_and_never_rents_the_work_buffer(AeadAlgorithm aead)
    {
        SkipUnlessSupported(aead);
        var container = DclContainer.Encrypt(Mk, Random(300), new EncryptionOptions(DclMode.DclInsideAead, aead));
        var points = new Points();
        var scratch = new List<byte[]>();
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(points.Context(scratch: scratch), Mk, Flip(container, 100, 1), DecryptionPolicy.Default, CancellationToken.None));
        points.AssertZeroAt("Auth.Failure");
        points.AssertZeroAt("Decrypt.Release.payload");
        Assert.Empty(points.At("Decrypt.Release.work")); // m2: the work buffer is acquired only after authentication succeeded
        Assert.Single(scratch);

        points.Seen.Clear();
        Assert.False(ContainerCore.Verify(points.Context(), Mk, Flip(container, container.Length - 1, 1), DecryptionPolicy.Default));
        points.AssertZeroAt("Auth.Failure");
        points.AssertZeroAt("Verify.Release.scratch");
    }

    [Fact]
    public void A_padding_failure_after_authentication_zeroes_the_work_buffer_at_the_failure_points()
    {
        var faulty = ContainerCore.Encrypt(new ContainerContext { Layer = IdentityInnerLayer.Instance, FixedSalt = new byte[32], FixedNonce = new byte[12] }, Mk, Enumerable.Repeat((byte)0x77, 32).ToArray(), Dcl2, null, CancellationToken.None);
        var points = new Points();
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(points.Context(), Mk, faulty, DecryptionPolicy.Default, CancellationToken.None));
        points.AssertZeroAt("Layer.PaddingFailure"); // inside the layer, right after its own ZeroMemory
        points.AssertZeroAt("Decrypt.Failure.work"); // in the container core, before the finally block
        points.AssertZeroAt("Decrypt.Release.payload");
        points.AssertZeroAt("Decrypt.Release.work");
    }

    [Fact]
    public void An_encrypt_failure_zeroes_the_payload_buffer_before_it_is_returned()
    {
        var points = new Points();
        Assert.Throws<InvalidOperationException>(() => ContainerCore.Encrypt(points.Context(new PlaintextWritingFailingLayer()), Mk, Random(300), Dcl2, null, CancellationToken.None));
        points.AssertZeroAt("Encrypt.Release.payload");
    }

    [Fact]
    public void Buffers_above_the_pooled_limit_are_exact_size_zeroed_and_the_work_buffer_is_rented_only_after_authentication()
    {
        // 16 MiB + 16 bytes in mode 1 (cheap): above the pooled limit, so exact-size arrays are used (m2).
        var length = ContainerCore.PooledLimit + 16;
        var plaintext = Random(length);
        var points = new Points();
        var scratch = new List<byte[]>();
        var container = ContainerCore.Encrypt(points.Context(scratch: scratch), Mk, plaintext, new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        Assert.Equal(length, Assert.Single(scratch).Length); // exact size, not rounded up to a power of two
        points.AssertZeroAt("Encrypt.Release.payload");

        scratch.Clear();
        var back = ContainerCore.Decrypt(points.Context(scratch: scratch), Mk, container, DecryptionPolicy.Default, CancellationToken.None);
        Assert.True(plaintext.AsSpan().SequenceEqual(back));
        Assert.Equal(2, scratch.Count);
        Assert.All(scratch, s => Assert.Equal(length, s.Length));
        points.AssertZeroAt("Decrypt.Release.payload");
        // M10: in mode 1 the exact-size work buffer is the result (no third copy), so it is handed over and not released.
        Assert.Same(scratch[1], back);
        Assert.Empty(points.At("Decrypt.Release.work"));
        Assert.All(scratch[0], b => Assert.Equal(0, b)); // the payload: exact arrays are not pooled, so this is the explicit zeroing and nothing else

        scratch.Clear();
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(points.Context(scratch: scratch), Mk, Flip(container, 200, 1), DecryptionPolicy.Default, CancellationToken.None));
        Assert.Single(scratch);
    }

    [Fact]
    public void Peak_allocation_of_a_large_decrypt_stays_within_the_documented_bound()
    {
        // m2: exact-size scratch buffers, never the power-of-two rounding (128 MiB for 64 MiB + 16). M10: in mode 1 the work buffer is the result,
        // so 2 x payload; in mode 2 the result is a separate copy without the padding, so 3 x payload (plus the parallel chunk buffers, 8 x 64 KiB at most, allocated by the calling thread).
        var length = ContainerCore.PooledLimit + 16;
        var container = ContainerCore.Encrypt(ContainerContext.Production, Mk, new byte[length], new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        var before = GC.GetAllocatedBytesForCurrentThread();
        _ = ContainerCore.Decrypt(ContainerContext.Production, Mk, container, DecryptionPolicy.Default, CancellationToken.None);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.InRange(allocated, 2L * length, (2L * length) + (1024 * 1024));

        var dcl = ContainerCore.Encrypt(ContainerContext.Production, Mk, new byte[length], new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm), null, CancellationToken.None);
        before = GC.GetAllocatedBytesForCurrentThread();
        var back = ContainerCore.Decrypt(ContainerContext.Production, Mk, dcl, DecryptionPolicy.Default, CancellationToken.None);
        allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(length, back.Length); // mode 2: the padding is removed, the buffer is never handed over
        Assert.InRange(allocated, 3L * length, (3L * length) + (2 * 1024 * 1024));
    }
}
