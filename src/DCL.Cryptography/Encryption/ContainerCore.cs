using System.Buffers;
using System.Security.Cryptography;
using DCL.Cryptography.KeyManagement;

namespace DCL.Cryptography.Encryption;

/// <summary>The normative encrypt and decrypt flows (AEAD_SPECIFICATION.md sections 4 and 5; DCL_CONTAINER_SPECIFICATION.md sections 5 and 6), parameterized by an <see cref="ContainerContext"/>.</summary>
internal static class ContainerCore
{
    /// <summary>Checks a plaintext length against the 64 MiB cap before anything is allocated.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The length is negative or above the cap.</exception>
    public static void RequirePlaintextLength(long length)
    {
        if (length is < 0 or > ContainerLimits.MaxPlaintextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "The plaintext length is outside 0 to 64 MiB.");
        }
    }

    public static byte[] Encrypt(ContainerContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> plaintext, EncryptionOptions options, byte[]? fixedSeed, CancellationToken cancellationToken)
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

        if (!ContainerHeader.IsValidPayloadLength(options.Mode, payloadLength))
        {
            throw new InvalidOperationException("The inner layer failed.");
        }

        var output = new byte[checked(ContainerLimits.Overhead + payloadLength)];
        var payload = Acquire(payloadLength, out var payloadPooled);
        Span<byte> keyA = stackalloc byte[DclKeySchedule.KeyLength];
        try
        {
            context.ScratchObserver?.Invoke(payload);
            var header = output.AsSpan(0, ContainerLimits.HeaderLength);
            ContainerHeader.Write(header, options.Mode, options.Algorithm, payloadLength);
            Fill(header.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength), context.FixedSalt);
            Fill(header.Slice(ContainerHeader.NonceOffset, ContainerHeader.NonceLength), context.FixedNonce);

            try
            {
                layer.Encrypt(masterKey, header.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength), plaintext, header.Slice(ContainerHeader.SeedOffset, ContainerHeader.SeedLength), payload.AsSpan(0, payloadLength), cancellationToken);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException && !IsCallerCancellation(ex, cancellationToken))
            {
                throw new InvalidOperationException("The inner layer failed.");
            }

            Trace(context, "DeriveAeadKey");
            DclKeySchedule.DeriveAeadKey(masterKey, header.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength), (byte)options.Mode, (byte)options.Algorithm, keyA);
            Trace(context, "AeadSeal");
            AeadCipher.Seal(
                options.Algorithm,
                keyA,
                header.Slice(ContainerHeader.NonceOffset, ContainerHeader.NonceLength),
                payload.AsSpan(0, payloadLength),
                output.AsSpan(ContainerLimits.HeaderLength, payloadLength),
                output.AsSpan(ContainerLimits.HeaderLength + payloadLength, ContainerLimits.TagLength),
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
            SecretMemory.Clear(keyA, "K_A", context.SecretObserver);
            Release(context, "Encrypt.Release.payload", payload, payloadPooled);
        }
    }

    public static byte[] Decrypt(ContainerContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> container, DecryptionPolicy policy, CancellationToken cancellationToken)
    {
        RequireMasterKey(masterKey);
        ArgumentNullException.ThrowIfNull(policy);
        cancellationToken.ThrowIfCancellationRequested();
        Span<byte> headerBytes = stackalloc byte[ContainerLimits.HeaderLength];
        var header = ParseSnapshot(container, headerBytes);
        header.CheckPolicy(policy);
        RequireSupported(context, header.Algorithm);

        var length = header.PayloadLength;
        byte[]? payload = Acquire(length, out var payloadPooled);
        byte[]? work = null;
        var workPooled = false;
        try
        {
            context.ScratchObserver?.Invoke(payload);
            Authenticate(context, masterKey, headerBytes, container, header, payload.AsSpan(0, length));

            // Only now: the tag verified. The work buffer is acquired after authentication so that a forged container costs one buffer, not two.
            work = Acquire(length, out workPooled);
            context.ScratchObserver?.Invoke(work);
            // Salt and seed come from the private header snapshot that was authenticated, never from the caller's memory again (no double fetch).
            var salt = headerBytes.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength);
            var seed = headerBytes.Slice(ContainerHeader.SeedOffset, ContainerHeader.SeedLength);
            var layer = context.LayerFor(header.Mode, null);
            byte[]? result = null;
            try
            {
                var plaintextLength = layer.Decrypt(masterKey, salt, seed, payload.AsSpan(0, length), work.AsSpan(0, length), cancellationToken);
                // The largest mode 2 payload (64 MiB + 16) with a short padding would decode to more than the plaintext cap.
                if (plaintextLength < 0 || plaintextLength > length || plaintextLength > ContainerLimits.MaxPlaintextLength)
                {
                    throw new DecryptionFailedException();
                }

                // The authenticated payload is no longer needed: release it before the result is allocated (peak: input, work, result).
                Release(context, "Decrypt.Release.payload", payload, payloadPooled);
                payload = null;
                if (!workPooled && plaintextLength == work.Length)
                {
                    // M10: an exact-size array that was never pooled already holds exactly the plaintext (mode 1 above the pooled limit):
                    // hand it over instead of copying it into a third buffer. It is not zeroed: it is the caller's result.
                    result = work;
                    work = null;
                    return result;
                }

                context.BufferObserver?.Invoke("Decrypt.AllocateResult", default);
                result = new byte[plaintextLength];
                work.AsSpan(0, plaintextLength).CopyTo(result);
                return result;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (work is not null)
                {
                    context.BufferObserver?.Invoke("Decrypt.Failure.work", work.AsSpan(0, length));
                }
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

    public static bool Verify(ContainerContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> container, DecryptionPolicy policy)
    {
        RequireMasterKey(masterKey);
        ArgumentNullException.ThrowIfNull(policy);
        Span<byte> headerBytes = stackalloc byte[ContainerLimits.HeaderLength];
        var header = ParseSnapshot(container, headerBytes);
        header.CheckPolicy(policy);
        RequireSupported(context, header.Algorithm);

        var length = header.PayloadLength;
        var scratch = Acquire(length, out var scratchPooled);
        try
        {
            context.ScratchObserver?.Invoke(scratch);
            return TryAuthenticate(context, masterKey, headerBytes, container, header, scratch.AsSpan(0, length));
        }
        finally
        {
            Release(context, "Verify.Release.scratch", scratch, scratchPooled);
        }
    }

    /// <summary>Copies the 96 header bytes once into <paramref name="snapshot"/> and parses that copy against the real total length. Every later use of a header field reads the snapshot.</summary>
    private static ContainerHeader ParseSnapshot(ReadOnlySpan<byte> container, Span<byte> snapshot)
    {
        if (container.Length < ContainerLimits.HeaderLength)
        {
            return ContainerHeader.Parse(container); // throws TooShort
        }

        container[..ContainerLimits.HeaderLength].CopyTo(snapshot);
        return ContainerHeader.Parse(snapshot, container.Length);
    }

    private static void Authenticate(ContainerContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> headerBytes, ReadOnlySpan<byte> container, ContainerHeader header, Span<byte> payload)
    {
        if (!TryAuthenticate(context, masterKey, headerBytes, container, header, payload))
        {
            throw new DecryptionFailedException();
        }
    }

    /// <summary>Derives K_A only, verifies the tag and decrypts into <paramref name="payload"/>; zeroes K_A and, on failure, the payload.</summary>
    private static bool TryAuthenticate(ContainerContext context, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> headerBytes, ReadOnlySpan<byte> container, ContainerHeader header, Span<byte> payload)
    {
        Span<byte> keyA = stackalloc byte[DclKeySchedule.KeyLength];
        try
        {
            var aad = headerBytes; // the bytes exactly as read (one snapshot), never a re-serialization
            Trace(context, "DeriveAeadKey");
            DclKeySchedule.DeriveAeadKey(masterKey, headerBytes.Slice(ContainerHeader.SaltOffset, ContainerHeader.SaltLength), (byte)header.Mode, (byte)header.Algorithm, keyA);
            Trace(context, "AeadOpen");
            var ok = AeadCipher.Open(
                header.Algorithm,
                keyA,
                headerBytes.Slice(ContainerHeader.NonceOffset, ContainerHeader.NonceLength),
                container.Slice(ContainerLimits.HeaderLength, header.PayloadLength),
                container.Slice(ContainerLimits.HeaderLength + header.PayloadLength, ContainerLimits.TagLength),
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
            SecretMemory.Clear(keyA, "K_A", context.SecretObserver);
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
    private static void Release(ContainerContext context, string point, byte[] buffer, bool pooled)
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
        if (masterKey.Length != ContainerLimits.MasterKeyLength)
        {
            throw new ArgumentException($"The master key must have exactly {ContainerLimits.MasterKeyLength} bytes; found {masterKey.Length}.", nameof(masterKey));
        }
    }

    private static void RequireSupported(ContainerContext context, AeadAlgorithm algorithm)
    {
        if (!context.IsSupported(algorithm))
        {
            throw new PlatformNotSupportedException("The requested AEAD algorithm is not supported on this platform.");
        }
    }

    private static void Trace(ContainerContext context, string step) => context.Trace?.Invoke(step);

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
