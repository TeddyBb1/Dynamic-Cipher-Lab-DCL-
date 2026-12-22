using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DCL.Cryptography.Generation;

/// <summary>
/// The generator byte stream, parameterised by its domain-separation label (V1: <c>DCL-128/v1/profile</c>, V2: <c>DCL-128/v2/profile</c>, V3: <c>DCL-128/v3/profile</c>): block <c>c</c> is <c>HMAC-SHA256(key = seed, data = ASCII(label) || UInt32BE(c) || 0x01)</c>;
/// blocks are concatenated and consumed from the start. Each block equals a single-block HKDF-Expand with the seed as PRK; this is not a
/// continuous RFC 5869 expansion. The counter starts at 0, is never wrapped, and at most 65,536 blocks are produced. Each instance owns its state.
/// </summary>
internal sealed class HmacSha256ByteStream : IByteSource
{
    /// <summary>The domain-separation label, ASCII, without terminator.</summary>
    internal static ReadOnlySpan<byte> Label => "DCL-128/v1/profile"u8;

    /// <summary>The generator V2 domain-separation label, ASCII, without terminator.</summary>
    internal static ReadOnlySpan<byte> LabelV2 => "DCL-128/v2/profile"u8;

    /// <summary>The generator V3 domain-separation label, ASCII, without terminator.</summary>
    internal static ReadOnlySpan<byte> LabelV3 => "DCL-128/v3/profile"u8;

    /// <summary>The label of generator version 4.</summary>
    internal static ReadOnlySpan<byte> LabelV4 => "DCL-128/v4/profile"u8;

    /// <summary>The maximum number of 32-byte blocks one stream may produce.</summary>
    internal const int MaxBlocks = 65_536;

    private const int BlockSize = 32;
    private readonly byte[] _seed;
    private readonly byte[] _label;
    private readonly int _maxBlocks;
    private readonly byte[] _block = new byte[BlockSize];
    private int _position = BlockSize;
    private int _counter;

    internal HmacSha256ByteStream(byte[] seedSnapshot, int maxBlocks = MaxBlocks)
        : this(seedSnapshot, Label, maxBlocks)
    {
    }

    internal HmacSha256ByteStream(byte[] seedSnapshot, ReadOnlySpan<byte> label, int maxBlocks = MaxBlocks)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBlocks, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(label.Length, 64);
        _seed = seedSnapshot;
        _label = label.ToArray();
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

            ComputeBlock(_seed, _label, (uint)_counter, _block);
            _counter++;
            _position = 0;
        }

        BytesConsumed++;
        return _block[_position++];
    }

    /// <summary>Computes V1 block <paramref name="counter"/> for <paramref name="seed"/>.</summary>
    internal static void ComputeBlock(ReadOnlySpan<byte> seed, uint counter, Span<byte> destination) =>
        ComputeBlock(seed, Label, counter, destination);

    /// <summary>Computes block <paramref name="counter"/> of the stream named by <paramref name="label"/> for <paramref name="seed"/>.</summary>
    internal static void ComputeBlock(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> label, uint counter, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(label.Length, 64); // bounds the stackalloc below, as in the constructor
        Span<byte> data = stackalloc byte[label.Length + 4 + 1];
        label.CopyTo(data);
        BinaryPrimitives.WriteUInt32BigEndian(data.Slice(label.Length, 4), counter);
        data[label.Length + 4] = 0x01;
        if (HMACSHA256.HashData(seed, data, destination) != BlockSize)
        {
            throw new InvalidOperationException("Unexpected HMAC length.");
        }
    }
}
