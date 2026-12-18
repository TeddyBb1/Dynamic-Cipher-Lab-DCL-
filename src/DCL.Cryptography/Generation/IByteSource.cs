namespace DCL.Cryptography.Generation;

/// <summary>A sequential source of bytes for the profile generator. Internal: production code uses only <see cref="HmacSha256ByteStream"/>; tests inject scripted sources to reach rare rejection paths.</summary>
internal interface IByteSource
{
    /// <summary>Returns the next byte of the stream.</summary>
    /// <exception cref="ProfileGenerationException">The source is exhausted.</exception>
    byte Next();

    /// <summary>Gets the number of 32-byte stream blocks produced so far (0 for sources that have no blocks).</summary>
    int BlocksProduced { get; }

    /// <summary>Gets the number of bytes handed out so far.</summary>
    long BytesConsumed { get; }
}
