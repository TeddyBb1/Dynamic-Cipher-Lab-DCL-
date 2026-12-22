using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using DCL.Cryptography.KeyManagement;

namespace DCL.Cryptography.Encryption;

/// <summary>The normative encrypt and decrypt flows (AEAD_SPECIFICATION.md sections 4 and 5), parameterized by an <see cref="EnvelopeContext"/>.</summary>
internal static class EnvelopeCore
{
    /// <summary>Checks a plaintext length against the 64 MiB cap before anything is allocated.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The length is negative or above the cap.</exception>
    public static void RequirePlaintextLength(long length)
    {
        if (length is < 0 or > EnvelopeLimits.MaxPlaintextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "The plaintext length is outside 0 to 64 MiB.");
        }
    }

    public static byte[] Encrypt(EnvelopeContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, EncryptionOptions options, byte[]? fixedSeed, CancellationToken cancellationToken)
    {
        RequireMasterKey(masterKey);
        RequirePlaintextLength(plaintext.Length);
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();
        RequireSupported(context, options.Algorithm);

        var layer = context.LayerFor(options.Mode, fixedSeed);
        int payloadLength;
        try
        {
            payloadLength = layer.GetPayloadLength(plaintext.Length);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))
        {
            throw new InvalidOperationException("The inner layer failed.");
        }

        if (!EnvelopeHeader.IsValidPayloadLength(options.Mode, payloadLength))
        {
            throw new InvalidOperationException("The inner layer failed.");
        }

        var output = new byte[EnvelopeLimits.Overhead + payloadLength];
        var payload = Acquire(payloadLength, out var payloadPooled);
        Span<byte> keyA = stackalloc byte[DclKeySchedule.KeyLength];
        try
        {
            context.ScratchObserver?.Invoke(payload);
            var header = output.AsSpan(0, EnvelopeLimits.HeaderLength);
            "DCLX"u8.CopyTo(header);
            header[EnvelopeHeader.ModeOffset] = (byte)options.Mode;
            header[EnvelopeHeader.AeadIdOffset] = (byte)options.Algorithm;
            BinaryPrimitives.WriteUInt16BigEndian(header[EnvelopeHeader.GeneratorVersionOffset..], options.Mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0);
            Fill(header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), context.FixedSalt);
            Fill(header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength), context.FixedNonce);
            BinaryPrimitives.WriteUInt32BigEndian(header[EnvelopeHeader.PayloadLengthOffset..], (uint)payloadLength);

            try
            {
                layer.Encrypt(masterKey, header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), plaintext, header.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength), payload.AsSpan(0, payloadLength), cancellationToken);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))
            {
                throw new InvalidOperationException("The inner layer failed.");
            }

            Trace(context, "DeriveAeadKey");
            DclKeySchedule.DeriveAeadKey(masterKey, header.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), (byte)options.Mode, (byte)options.Algorithm, keyA);
            Trace(context, "AeadSeal");
            AeadCipher.Seal(
                options.Algorithm,
                keyA,
                header.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength),
                payload.AsSpan(0, payloadLength),
                output.AsSpan(EnvelopeLimits.HeaderLength, payloadLength),
                output.AsSpan(EnvelopeLimits.HeaderLength + payloadLength, EnvelopeLimits.TagLength),
                header);
            return output;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(output);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyA);
            Release(context, "Encrypt.Release.payload", payload, payloadPooled);
        }
    }

    public static byte[] Decrypt(EnvelopeContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> envelope, DecryptionPolicy policy, CancellationToken cancellationToken)
    {
        RequireMasterKey(masterKey);
        ArgumentNullException.ThrowIfNull(policy);
        cancellationToken.ThrowIfCancellationRequested();
        Span<byte> headerBytes = stackalloc byte[EnvelopeLimits.HeaderLength];
        var header = ParseSnapshot(envelope, headerBytes);
        header.CheckPolicy(policy);
        RequireSupported(context, header.Algorithm);

        var length = header.PayloadLength;
        byte[]? payload = Acquire(length, out var payloadPooled);
        byte[]? work = null;
        var workPooled = false;
        try
        {
            context.ScratchObserver?.Invoke(payload);
            Authenticate(context, masterKey, headerBytes, envelope, header, payload.AsSpan(0, length));

            // Only now: the tag verified. The work buffer is acquired after authentication so that a forged envelope costs one buffer, not two.
            work = Acquire(length, out workPooled);
            context.ScratchObserver?.Invoke(work);
            // Salt and seed come from the private header snapshot that was authenticated, never from the caller's memory again (no double fetch).
            var salt = headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength);
            var seed = headerBytes.Slice(EnvelopeHeader.SeedOffset, EnvelopeHeader.SeedLength);
            var layer = context.LayerFor(header.Mode, null);
            byte[]? result = null;
            try
            {
                var plaintextLength = layer.Decrypt(masterKey, salt, seed, payload.AsSpan(0, length), work.AsSpan(0, length), cancellationToken);
                if (plaintextLength < 0 || plaintextLength > length)
                {
                    throw new DecryptionFailedException();
                }

                // The authenticated payload is no longer needed: release it before the result is allocated (peak: input, work, result).
                Release(context, "Decrypt.Release.payload", payload, payloadPooled);
                payload = null;
                result = new byte[plaintextLength];
                work.AsSpan(0, plaintextLength).CopyTo(result);
                return result;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                context.BufferObserver?.Invoke("Decrypt.Failure.work", work.AsSpan(0, length));
                if (result is not null)
                {
                    CryptographicOperations.ZeroMemory(result);
                }

                if (IsCallerCancellation(ex, cancellationToken))
                {
                    throw;
                }

                // Includes an OperationCanceledException that did not come from the caller's token: it is a failure of the inner layer.
                throw new DecryptionFailedException();
            }
        }
        finally
        {
            if (payload is not null)
            {
                Release(context, "Decrypt.Release.payload", payload, payloadPooled);
            }

            if (work is not null)
            {
                Release(context, "Decrypt.Release.work", work, workPooled);
            }
        }
    }

    public static bool Verify(EnvelopeContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> envelope, DecryptionPolicy policy)
    {
        RequireMasterKey(masterKey);
        ArgumentNullException.ThrowIfNull(policy);
        Span<byte> headerBytes = stackalloc byte[EnvelopeLimits.HeaderLength];
        var header = ParseSnapshot(envelope, headerBytes);
        header.CheckPolicy(policy);
        RequireSupported(context, header.Algorithm);

        var length = header.PayloadLength;
        var scratch = Acquire(length, out var scratchPooled);
        try
        {
            context.ScratchObserver?.Invoke(scratch);
            return TryAuthenticate(context, masterKey, headerBytes, envelope, header, scratch.AsSpan(0, length));
        }
        finally
        {
            Release(context, "Verify.Release.scratch", scratch, scratchPooled);
        }
    }

    /// <summary>Copies the 90 header bytes once into <paramref name="snapshot"/> and parses that copy against the real total length. Every later use of a header field reads the snapshot.</summary>
    private static EnvelopeHeader ParseSnapshot(ReadOnlySpan<byte> envelope, Span<byte> snapshot)
    {
        if (envelope.Length < EnvelopeLimits.HeaderLength)
        {
            return EnvelopeHeader.Parse(envelope); // throws TooShort
        }

        envelope[..EnvelopeLimits.HeaderLength].CopyTo(snapshot);
        return EnvelopeHeader.Parse(snapshot, envelope.Length);
    }

    private static void Authenticate(EnvelopeContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> headerBytes, ReadOnlySpan<byte> envelope, EnvelopeHeader header, Span<byte> payload)
    {
        if (!TryAuthenticate(context, masterKey, headerBytes, envelope, header, payload))
        {
            throw new DecryptionFailedException();
        }
    }

    /// <summary>Derives K_A only, verifies the tag and decrypts into <paramref name="payload"/>; zeroes K_A and, on failure, the payload.</summary>
    private static bool TryAuthenticate(EnvelopeContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> headerBytes, ReadOnlySpan<byte> envelope, EnvelopeHeader header, Span<byte> payload)
    {
        Span<byte> keyA = stackalloc byte[DclKeySchedule.KeyLength];
        try
        {
            var aad = headerBytes; // the bytes exactly as read (one snapshot), never a re-serialization
            Trace(context, "DeriveAeadKey");
            DclKeySchedule.DeriveAeadKey(masterKey, headerBytes.Slice(EnvelopeHeader.SaltOffset, EnvelopeHeader.SaltLength), (byte)header.Mode, (byte)header.Algorithm, keyA);
            Trace(context, "AeadOpen");
            var ok = AeadCipher.Open(
                header.Algorithm,
                keyA,
                headerBytes.Slice(EnvelopeHeader.NonceOffset, EnvelopeHeader.NonceLength),
                envelope.Slice(EnvelopeLimits.HeaderLength, header.PayloadLength),
                envelope.Slice(EnvelopeLimits.HeaderLength + header.PayloadLength, EnvelopeLimits.TagLength),
                payload,
                aad);
            if (!ok)
            {
                CryptographicOperations.ZeroMemory(payload);
                context.BufferObserver?.Invoke("Auth.Failure", payload);
            }

            return ok;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyA);
        }
    }

    /// <summary>Above this size scratch buffers are exact-size and not pooled: <c>ArrayPool.Shared</c> rounds up to the next power of two (64 MiB + 16 would become 128 MiB).</summary>
    internal const int PooledLimit = 16 * 1024 * 1024;

    private static byte[] Acquire(int length, out bool pooled)
    {
        pooled = length <= PooledLimit;
        return pooled ? ArrayPool<byte>.Shared.Rent(length) : GC.AllocateUninitializedArray<byte>(length);
    }

    /// <summary>Explicitly zeroes the whole array (never relying on <c>ArrayPool.Return(clearArray)</c>), shows it to the observer, then returns it to the pool if it was pooled.</summary>
    private static void Release(EnvelopeContext context, string point, byte[] buffer, bool pooled)
    {
        CryptographicOperations.ZeroMemory(buffer);
        context.BufferObserver?.Invoke(point, buffer);
        if (pooled)
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: false);
        }
    }

    /// <summary>True only when the exception is a cancellation requested through the caller's own token.</summary>
    private static bool IsCallerCancellation(Exception ex, CancellationToken token) => ex is OperationCanceledException && token.IsCancellationRequested;

    private static void RequireMasterKey(ReadOnlySpan<byte> masterKey)
    {
        if (masterKey.Length != EnvelopeLimits.MasterKeyLength)
        {
            throw new ArgumentException($"The master key must have exactly {EnvelopeLimits.MasterKeyLength} bytes; found {masterKey.Length}.", nameof(masterKey));
        }
    }

    private static void RequireSupported(EnvelopeContext context, AeadAlgorithm algorithm)
    {
        if (!context.IsSupported(algorithm))
        {
            throw new PlatformNotSupportedException("The requested AEAD algorithm is not supported on this platform.");
        }
    }

    private static void Trace(EnvelopeContext context, string step) => context.Trace?.Invoke(step);

    private static void Fill(Span<byte> destination, byte[]? fixedValue)
    {
        if (fixedValue is null)
        {
            RandomNumberGenerator.Fill(destination);
        }
        else
        {
            if (fixedValue.Length != destination.Length)
            {
                throw new ArgumentException("A fixed value has the wrong length.");
            }

            fixedValue.CopyTo(destination);
        }
    }
}
