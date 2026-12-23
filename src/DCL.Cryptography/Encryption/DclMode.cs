namespace DCL.Cryptography.Encryption;

/// <summary>The container mode byte (AEAD_SPECIFICATION.md section 2).</summary>
public enum DclMode : byte
{
    /// <summary>Mode 1: standard AEAD only; the inner layer is the identity.</summary>
    AeadOnly = 1,

    /// <summary>Mode 2: the experimental DCL-128 CBC layer inside the standard AEAD. The inner layer adds no security.</summary>
    DclInsideAead = 2,
}

/// <summary>The AEAD algorithm id byte (AEAD_SPECIFICATION.md section 1).</summary>
public enum AeadAlgorithm : byte
{
    /// <summary>Id 1: AES-256-GCM.</summary>
    Aes256Gcm = 1,

    /// <summary>Id 2: ChaCha20-Poly1305.</summary>
    ChaCha20Poly1305 = 2,
}
