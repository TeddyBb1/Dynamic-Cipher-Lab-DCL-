using System.Security.Cryptography;

namespace DCL.Cryptography.Encryption;

/// <summary>Clears stack buffers that held key material and reports the result to a test observer as a boolean, so no key byte ever leaves the buffer.</summary>
internal static class SecretMemory
{
    /// <summary>Zeroes <paramref name="secret"/>, then tells <paramref name="observer"/> (tests only) the buffer's name and whether it is now all zero.</summary>
    public static void Clear(Span<byte> secret, string name, Action<string, bool>? observer)
    {
        CryptographicOperations.ZeroMemory(secret);
        observer?.Invoke(name, !secret.ContainsAnyExcept((byte)0));
    }
}
