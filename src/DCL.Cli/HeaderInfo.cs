using System.Buffers.Binary;
using DCL.Cryptography.Encryption;

namespace DCL.Cli;

/// <summary>The public header of an envelope (AEAD_SPECIFICATION.md section 2), parsed without any key. The library's own parser is internal; this mirrors its checks in the same order.</summary>
internal sealed record HeaderInfo(DclMode Mode, AeadAlgorithm Algorithm, ushort GeneratorVersion, byte[] Salt, byte[] Nonce, byte[] Seed, uint PayloadLength, long FileLength)
{
    public static HeaderInfo Parse(ReadOnlySpan<byte> head, long fileLength)
    {
        static CliException Reject(EnvelopeFormatReason reason) => new(CliApp.Format, $"envelope format rejected: {reason}");

        if (head.Length < EnvelopeLimits.HeaderLength || fileLength < EnvelopeLimits.HeaderLength)
        {
            throw Reject(EnvelopeFormatReason.TooShort);
        }

        if (!head[..4].SequenceEqual("DCLX"u8))
        {
            throw Reject(EnvelopeFormatReason.Magic);
        }

        if (head[4] != 0)
        {
            throw Reject(EnvelopeFormatReason.Version);
        }

        if (head[5] is < 1 or > 2)
        {
            throw Reject(EnvelopeFormatReason.Mode);
        }

        if (head[6] is < 1 or > 2)
        {
            throw Reject(EnvelopeFormatReason.AeadId);
        }

        if (head[7] != 0)
        {
            throw Reject(EnvelopeFormatReason.Flags);
        }

        var mode = (DclMode)head[5];
        var generatorVersion = BinaryPrimitives.ReadUInt16BigEndian(head[8..]);
        if (generatorVersion != (mode == DclMode.DclInsideAead ? (ushort)4 : (ushort)0))
        {
            throw Reject(EnvelopeFormatReason.GeneratorVersion);
        }

        var seed = head.Slice(54, 32);
        if (mode == DclMode.AeadOnly && seed.ContainsAnyExcept((byte)0))
        {
            throw Reject(EnvelopeFormatReason.Seed);
        }

        var payload = BinaryPrimitives.ReadUInt32BigEndian(head[86..]);
        var validPayload = mode == DclMode.AeadOnly
            ? payload <= EnvelopeLimits.MaxPlaintextLength
            : payload is >= 16 and <= EnvelopeLimits.MaxPayloadLength && payload % 16 == 0;
        if (!validPayload)
        {
            throw Reject(EnvelopeFormatReason.PayloadLength);
        }

        if (fileLength != EnvelopeLimits.Overhead + (long)payload)
        {
            throw Reject(EnvelopeFormatReason.TotalLength);
        }

        return new HeaderInfo(mode, (AeadAlgorithm)head[6], generatorVersion, head.Slice(10, 32).ToArray(), head.Slice(42, 12).ToArray(), seed.ToArray(), payload, fileLength);
    }
}
