using System.Buffers.Binary;
using System.Security.Cryptography;

namespace DCL.Cryptography.KeyManagement;

/// <summary>
/// DCL key schedule v1 (KEY_SCHEDULE_SPECIFICATION.md section 3): two-level HKDF-SHA-256 from the master key and the public salt.
/// Only <see cref="HKDF"/> of the BCL is used. Every method writes into caller-owned spans; nothing is returned, logged or stored,
/// and no key is allocated on the managed heap. Wrong lengths throw <see cref="ArgumentException"/> whose message names lengths only.
/// </summary>
internal static class DclKeySchedule
{
    /// <summary>Master key length in bytes.</summary>
    public const int MasterKeyLength = 32;

    /// <summary>Salt length in bytes.</summary>
    public const int SaltLength = 32;

    /// <summary>Length of one round key in bytes.</summary>
    public const int RoundKeyLength = 16;

    /// <summary>Maximum number of round keys.</summary>
    public const int MaxRoundKeys = 256;

    /// <summary>Length of K_A, K_T.</summary>
    public const int KeyLength = 32;

    /// <summary>Length of the inner IV.</summary>
    public const int IvLength = 16;

    private static ReadOnlySpan<byte> AeadLabel => "DCL-128/v1/aead"u8;

    private static ReadOnlySpan<byte> TransformLabel => "DCL-128/v1/transform"u8;

    private static ReadOnlySpan<byte> RoundKeysLabel => "DCL-128/v1/roundkeys"u8;

    private static ReadOnlySpan<byte> IvLabel => "DCL-128/v1/iv"u8;

    /// <summary>Derives <c>K_A = HKDF(SHA-256, MK, 32, salt, "DCL-128/v1/aead" || mode || aeadId)</c>.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="salt">Exactly 32 bytes.</param>
    /// <param name="mode">1 or 2.</param>
    /// <param name="aeadId">1 or 2.</param>
    /// <param name="key32">Exactly 32 bytes; receives K_A.</param>
    public static void DeriveAeadKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, byte mode, byte aeadId, Span<byte> key32)
    {
        RequireLength(masterKey.Length, MasterKeyLength, nameof(masterKey));
        RequireLength(salt.Length, SaltLength, nameof(salt));
        RequireLength(key32.Length, KeyLength, nameof(key32));
        if (mode is < 1 or > 2)
        {
            throw new ArgumentException("The mode must be 1 or 2.", nameof(mode));
        }

        if (aeadId is < 1 or > 2)
        {
            throw new ArgumentException("The AEAD id must be 1 or 2.", nameof(aeadId));
        }

        Span<byte> info = stackalloc byte[17];
        AeadLabel.CopyTo(info);
        info[15] = mode;
        info[16] = aeadId;
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, info);
    }

    /// <summary>Derives <c>K_T = HKDF(SHA-256, MK, 32, salt, "DCL-128/v1/transform")</c>.</summary>
    /// <param name="masterKey">Exactly 32 bytes.</param>
    /// <param name="salt">Exactly 32 bytes.</param>
    /// <param name="key32">Exactly 32 bytes; receives K_T.</param>
    public static void DeriveTransformKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, Span<byte> key32)
    {
        RequireLength(masterKey.Length, MasterKeyLength, nameof(masterKey));
        RequireLength(salt.Length, SaltLength, nameof(salt));
        RequireLength(key32.Length, KeyLength, nameof(key32));
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key32, salt, TransformLabel);
    }

    /// <summary>Derives <c>K[k] = HKDF-Expand(K_T, "DCL-128/v1/roundkeys" || U16(k) || U16(n), 16)</c> for <c>k = 0 .. n-1</c>.</summary>
    /// <param name="transformKey">Exactly 32 bytes (K_T, used as the PRK).</param>
    /// <param name="n">Number of round keys, 1 to 256.</param>
    /// <param name="roundKeys">Exactly <c>16 n</c> bytes.</param>
    public static void DeriveRoundKeys(ReadOnlySpan<byte> transformKey, int n, Span<byte> roundKeys)
    {
        RequireLength(transformKey.Length, KeyLength, nameof(transformKey));
        RequireCount(n);
        RequireLength(roundKeys.Length, RoundKeyLength * n, nameof(roundKeys));

        Span<byte> info = stackalloc byte[24];
        RoundKeysLabel.CopyTo(info);
        BinaryPrimitives.WriteUInt16BigEndian(info[22..], (ushort)n);
        for (var k = 0; k < n; k++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(info[20..], (ushort)k);
            HKDF.Expand(HashAlgorithmName.SHA256, transformKey, roundKeys.Slice(k * RoundKeyLength, RoundKeyLength), info);
        }
    }

    /// <summary>Derives <c>IV = HKDF-Expand(K_T, "DCL-128/v1/iv" || U16(n), 16)</c>.</summary>
    /// <param name="transformKey">Exactly 32 bytes (K_T, used as the PRK).</param>
    /// <param name="n">Number of round keys, 1 to 256.</param>
    /// <param name="iv16">Exactly 16 bytes.</param>
    public static void DeriveIv(ReadOnlySpan<byte> transformKey, int n, Span<byte> iv16)
    {
        RequireLength(transformKey.Length, KeyLength, nameof(transformKey));
        RequireCount(n);
        RequireLength(iv16.Length, IvLength, nameof(iv16));

        Span<byte> info = stackalloc byte[15];
        IvLabel.CopyTo(info);
        BinaryPrimitives.WriteUInt16BigEndian(info[13..], (ushort)n);
        HKDF.Expand(HashAlgorithmName.SHA256, transformKey, iv16, info);
    }

    private static void RequireLength(int actual, int expected, string name)
    {
        if (actual != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes; found {actual}.", name);
        }
    }

    private static void RequireCount(int n)
    {
        if (n is < 1 or > MaxRoundKeys)
        {
            throw new ArgumentException($"The round key count must be 1 to {MaxRoundKeys}; found {n}.", nameof(n));
        }
    }
}
