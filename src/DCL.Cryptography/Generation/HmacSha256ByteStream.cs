using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DCL.Cryptography.Generation;

/// <summary>
/// The generator V1 byte stream: block <c>c</c> is <c>HMAC-SHA256(key = seed, data = ASCII("DCL-128/v1/profile") || UInt32BE(c) || 0x01)</c>;
/// blocks are concatenated and consumed from the start. Each block equals a single-block HKDF-Expand with the seed as PRK; this is not a
/// continuous RFC 5869 expansion. The counter starts at 0, is never wrapped, and at most 65,536 blocks are produced. Each instance owns its state.
/// </summary>
internal sealed class HmacSha256ByteStream : IByteSource
{
    /// <summary>The domain-separation label, ASCII, without terminator.</summary>
    internal static ReadOnlySpan<byte> Label => "DCL-128/v1/profile"u8;

    /// <summary>The maximum number of 32-byte blocks one stream may produce.</summary>
    internal const int MaxBlocks = 65_536;

    private const int BlockSize = 32;
    private readonly byte[] _seed;
    private readonly int _maxBlocks;
    private readonly byte[] _block = new byte[BlockSize];
    private int _position = BlockSize;
    private int _counter;

    internal HmacSha256ByteStream(byte[] seedSnapshot, int maxBlocks = MaxBlocks)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBlocks, 1);
        _seed = seedSnapshot;
        _maxBlocks = maxBlocks;
    }

    /// <summary>Gets the number of blocks produced so far.</summary>
    public int BlocksProduced => _counter;

    /// <summary>Gets the number of bytes consumed so far.</summary>
    public long BytesConsumed { get; private set; }

    public byte Next()
    {
        if (_position == BlockSize)
        {
            if (_counter >= _maxBlocks)
            {
                throw new ProfileGenerationException(ProfileGenerationFailure.ByteStreamExhausted);
            }

            ComputeBlock(_seed, (uint)_counter, _block);
            _counter++;
            _position = 0;
        }

        BytesConsumed++;
        return _block[_position++];
    }

    /// <summary>Computes block <paramref name="counter"/> for <paramref name="seed"/>.</summary>
    internal static void ComputeBlock(ReadOnlySpan<byte> seed, uint counter, Span<byte> destination)
    {
        Span<byte> data = stackalloc byte[18 + 4 + 1];
        Label.CopyTo(data);
        BinaryPrimitives.WriteUInt32BigEndian(data.Slice(18, 4), counter);
        data[22] = 0x01;
        if (HMACSHA256.HashData(seed, data, destination) != BlockSize)
        {
            throw new InvalidOperationException("Unexpected HMAC length.");
        }
    }
}
