namespace DCL.Cryptography.Generation;

/// <summary>Why deterministic profile generation failed. Every failure is explicit; there is no fallback profile.</summary>
public enum ProfileGenerationFailure
{
    /// <summary>The byte stream reached its maximum number of blocks (<c>HmacSha256ByteStream.MaxBlocks</c>, 65,536; see the specification).</summary>
    ByteStreamExhausted = 1,

    /// <summary>A bounded draw rejected its maximum number of consecutive bytes (1,024; see the specification).</summary>
    SamplingExhausted = 2,

    /// <summary>A parameter set was rejected <see cref="CipherProfileGenerator.MaxCandidateAttempts"/> times in a row (version 2 also applies the same cap to its binary matrices A and B).</summary>
    CandidateCapExceeded = 3,
}
