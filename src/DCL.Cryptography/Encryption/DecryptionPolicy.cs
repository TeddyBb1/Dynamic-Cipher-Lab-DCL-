using System.Collections.ObjectModel;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// The caller's decryption policy (AEAD_SPECIFICATION.md section 5, step 2): allowed modes, AEAD algorithms and generator versions and a maximum payload length.
/// A header that does not match is rejected with <see cref="ContainerFormatException"/>; there is no fallback. Immutable; holds no secret.
/// The generator-version rule applies to mode 2 only (mode 1 carries generator version 0 and no profile).
/// </summary>
public sealed class DecryptionPolicy
{
    private readonly DclMode[] _modes;
    private readonly AeadAlgorithm[] _algorithms;
    private readonly ushort[] _generatorVersions;

    /// <summary>Gets the default policy: both modes, both AEADs, generator version 4, maximum payload 64 MiB + 16 bytes.</summary>
    public static DecryptionPolicy Default { get; } = new();

    /// <summary>Initializes a policy; a <see langword="null"/> argument selects the default for that item.</summary>
    /// <param name="allowedModes">Allowed modes (default both); must not be empty.</param>
    /// <param name="allowedAlgorithms">Allowed AEAD algorithms (default both); must not be empty.</param>
    /// <param name="allowedGeneratorVersions">Allowed generator versions for mode 2 (default 4); must not be empty. Only version 4 exists in container version 1, so 4 is the only accepted value.</param>
    /// <param name="maxPayloadLength">Maximum payload length in bytes, 0 to the hard cap.</param>
    /// <exception cref="ArgumentException">A set is empty or holds an undefined value, or a generator version other than 4 is given (V4 only).</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxPayloadLength"/> is negative or above the hard cap.</exception>
    public DecryptionPolicy(
        IEnumerable<DclMode>? allowedModes = null,
        IEnumerable<AeadAlgorithm>? allowedAlgorithms = null,
        IEnumerable<ushort>? allowedGeneratorVersions = null,
        int maxPayloadLength = ContainerLimits.MaxPayloadLength)
    {
        _modes = allowedModes is null ? [DclMode.AeadOnly, DclMode.DclInsideAead] : allowedModes.Distinct().ToArray();
        _algorithms = allowedAlgorithms is null ? [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] : allowedAlgorithms.Distinct().ToArray();
        _generatorVersions = allowedGeneratorVersions is null ? [4] : allowedGeneratorVersions.Distinct().ToArray();
        if (_modes.Length == 0 || _algorithms.Length == 0 || _generatorVersions.Length == 0
            || _modes.Any(m => !Enum.IsDefined(m)) || _algorithms.Any(a => !Enum.IsDefined(a)))
        {
            throw new ArgumentException("Every allowed set must be non-empty and contain defined values.");
        }

        if (_generatorVersions.Any(v => v != 4))
        {
            throw new ArgumentException("Only generator version 4 is supported in container version 1.", nameof(allowedGeneratorVersions));
        }

        if (maxPayloadLength is < 0 or > ContainerLimits.MaxPayloadLength)
        {
            throw new ArgumentOutOfRangeException(nameof(maxPayloadLength));
        }

        MaxPayloadLength = maxPayloadLength;
        AllowedModes = Array.AsReadOnly(_modes);
        AllowedAlgorithms = Array.AsReadOnly(_algorithms);
        AllowedGeneratorVersions = Array.AsReadOnly(_generatorVersions);
    }

    /// <summary>Gets the maximum accepted payload length in bytes.</summary>
    public int MaxPayloadLength { get; }

    /// <summary>Gets the allowed modes (a read-only view: it cannot be cast to a writable array or list).</summary>
    public IReadOnlyList<DclMode> AllowedModes { get; }

    /// <summary>Gets the allowed AEAD algorithms.</summary>
    public IReadOnlyList<AeadAlgorithm> AllowedAlgorithms { get; }

    /// <summary>Gets the allowed generator versions (mode 2).</summary>
    public IReadOnlyList<ushort> AllowedGeneratorVersions { get; }

    internal bool AllowsMode(DclMode mode) => Array.IndexOf(_modes, mode) >= 0;

    internal bool AllowsAlgorithm(AeadAlgorithm algorithm) => Array.IndexOf(_algorithms, algorithm) >= 0;

    internal bool AllowsGeneratorVersion(ushort version) => Array.IndexOf(_generatorVersions, version) >= 0;
}
