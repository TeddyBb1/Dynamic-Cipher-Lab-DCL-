using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// EXPERIMENTAL CBC engine over <see cref="ExperimentalTransformationPipeline"/> with PKCS#7 padding (ENCRYPTION_ENGINE_SPECIFICATION.md sections 2 and 3).
/// No security claim. All-or-nothing: after any exception the destination is zeroed. A <see cref="CancellationToken"/> is checked every 4,096 blocks.
/// </summary>
internal static class DclCbcEngine
{
    /// <summary>Block size in bytes.</summary>
    public const int BlockSize = ProfileLimits.BlockSizeBytes;

    /// <summary>Blocks between two cancellation checks.</summary>
    public const int CancellationInterval = 4096;

    /// <summary>The padded length for a plaintext of <paramref name="plaintextLength"/> bytes: the next multiple of 16 strictly above it.</summary>
    public static int PaddedLength(int plaintextLength)
    {
        if (plaintextLength is < 0 or > ContainerLimits.MaxPlaintextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintextLength));
        }

        return ((plaintextLength / BlockSize) + 1) * BlockSize;
    }

    /// <summary>
    /// Pads and encrypts (<paramref name="checkpoint"/> is a test seam called with the block index at every cancellation check;
    /// <paramref name="chainObserver"/> is a test seam that receives the CBC chaining buffer, which starts as a copy of the secret IV, after it was zeroed in <c>finally</c>).
    /// <paramref name="payload"/> must have exactly <see cref="PaddedLength"/> bytes.
    /// </summary>
    public static void Encrypt(ExperimentalTransformationPipeline pipeline, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> plaintext, Span<byte> payload, CancellationToken cancellationToken, Action<int>? checkpoint = null, Action<ReadOnlySpan<byte>>? chainObserver = null)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        RequireIv(iv);
        if (payload.Length != PaddedLength(plaintext.Length))
        {
            throw new ArgumentException($"The payload buffer must have {PaddedLength(plaintext.Length)} bytes; found {payload.Length}.", nameof(payload));
        }

        Span<byte> chain = stackalloc byte[BlockSize];
        try
        {
            var blocks = payload.Length / BlockSize;
            iv.CopyTo(chain);
            for (var i = 0; i < blocks; i++)
            {
                if (i % CancellationInterval == 0)
                {
                    checkpoint?.Invoke(i);
                    cancellationToken.ThrowIfCancellationRequested();
                }

                var offset = i * BlockSize;
                var block = payload.Slice(offset, BlockSize);
                var remaining = plaintext.Length - offset;
                if (remaining >= BlockSize)
                {
                    plaintext.Slice(offset, BlockSize).CopyTo(block);
                }
                else
                {
                    plaintext[offset..].CopyTo(block);
                    block[remaining..].Fill((byte)(BlockSize - remaining));
                }

                Xor(block, chain);
                pipeline.Forward(block);
                block.CopyTo(chain);
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(payload);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chain);
            chainObserver?.Invoke(chain);
        }
    }

    /// <summary>CBC inverse without padding removal. <paramref name="destination"/> must have the length of <paramref name="payload"/>.</summary>
    public static void DecryptBlocks(ExperimentalTransformationPipeline pipeline, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> payload, Span<byte> destination, CancellationToken cancellationToken, Action<int>? checkpoint = null)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        RequireIv(iv);
        if (payload.Length < BlockSize || payload.Length % BlockSize != 0 || destination.Length != payload.Length)
        {
            throw new ArgumentException("The payload must be a non-empty multiple of 16 bytes and the destination must have the same length.", nameof(payload));
        }

        try
        {
            var blocks = payload.Length / BlockSize;
            for (var i = 0; i < blocks; i++)
            {
                if (i % CancellationInterval == 0)
                {
                    checkpoint?.Invoke(i);
                    cancellationToken.ThrowIfCancellationRequested();
                }

                var offset = i * BlockSize;
                var block = destination.Slice(offset, BlockSize);
                payload.Slice(offset, BlockSize).CopyTo(block);
                pipeline.Inverse(block);
                Xor(block, i == 0 ? iv : payload.Slice(offset - BlockSize, BlockSize));
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(destination);
            throw;
        }
    }

    /// <summary>
    /// Validates PKCS#7 padding without a data-dependent branch on the pad bytes and returns the plaintext length, or -1 if the padding is invalid
    /// (also when the length is not a positive multiple of 16, which is public structure).
    /// </summary>
    public static int RemovePadding(ReadOnlySpan<byte> padded)
    {
        if (padded.Length < BlockSize || padded.Length % BlockSize != 0)
        {
            return -1;
        }

        int pad = padded[^1];
        var badRange = (int)((uint)((pad - 1) | (BlockSize - pad)) >> 31); // 1 if pad < 1 or pad > 16
        var diff = 0;
        for (var i = 0; i < BlockSize; i++)
        {
            var covered = (int)((uint)(i - pad) >> 31); // 1 if i < pad
            diff |= (padded[padded.Length - 1 - i] ^ pad) & -covered;
        }

        var badBytes = (int)((uint)(diff | -diff) >> 31); // 1 if any covered byte differs
        var invalid = badRange | badBytes;
        var length = padded.Length - pad;
        return (length & (invalid - 1)) | -invalid;
    }

    private static void RequireIv(ReadOnlySpan<byte> iv)
    {
        if (iv.Length != BlockSize)
        {
            throw new ArgumentException($"The IV must have {BlockSize} bytes; found {iv.Length}.", nameof(iv));
        }
    }

    private static void Xor(Span<byte> block, ReadOnlySpan<byte> other)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            block[i] ^= other[i];
        }
    }
}
