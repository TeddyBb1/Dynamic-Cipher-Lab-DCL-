using System.Collections.Immutable;

namespace DCL.Cryptography.Domain;

/// <summary>
/// A DCL-128 cipher profile: provenance (generator version and seed) plus the explicit list of rounds.
/// The profile's function is the composition of all its transformations in order. A profile is public data and holds no key material.
/// Immutable, with element-wise equality. Rules are checked by <see cref="Validation.ProfileValidator"/>, not by the constructor.
/// </summary>
public sealed class CipherProfile : IEquatable<CipherProfile>
{
    private readonly int _hashCode;

    /// <summary>Creates a profile and copies <paramref name="seed"/> and <paramref name="rounds"/>.</summary>
    /// <param name="generatorVersion">0 for a manual profile, otherwise the version of the generator that produced the profile.</param>
    /// <param name="seed">The seed: empty for a manual profile, 32 bytes otherwise (checked by the validator).</param>
    /// <param name="rounds">The rounds in application order.</param>
    /// <exception cref="ArgumentException">A round is <see langword="null"/>.</exception>
    public CipherProfile(ushort generatorVersion, ReadOnlySpan<byte> seed, params ReadOnlySpan<RoundDefinition> rounds)
    {
        // Copy first, then check and hash the private copies only: the caller's memory may be changed by another thread at any time.
        var seedCopy = ImmutableArray.Create(seed);
        var roundsCopy = ImmutableArray.Create(rounds);

        var count = 0;
        foreach (var round in roundsCopy)
        {
            if (round is null)
            {
                throw new ArgumentException("A round must not be null.", nameof(rounds));
            }

            count += round.Transformations.Length;
        }

        GeneratorVersion = generatorVersion;
        Seed = seedCopy;
        Rounds = roundsCopy;
        TransformationCount = count;

        var hash = default(HashCode);
        hash.Add(generatorVersion);
        hash.AddBytes(seedCopy.AsSpan());
        foreach (var round in roundsCopy)
        {
            hash.Add(round);
        }

        _hashCode = hash.ToHashCode();
    }

    /// <summary>Gets the generator version; <see cref="ProfileLimits.ManualGeneratorVersion"/> (0) marks a manual profile.</summary>
    public ushort GeneratorVersion { get; }

    /// <summary>Gets the seed (a private copy).</summary>
    public ImmutableArray<byte> Seed { get; }

    /// <summary>Gets the rounds in application order (a private copy).</summary>
    public ImmutableArray<RoundDefinition> Rounds { get; }

    /// <summary>Gets the total number of transformations over all rounds.</summary>
    public int TransformationCount { get; }

    /// <summary>Gets a value indicating whether the profile is manual (generator version 0).</summary>
    public bool IsManual => GeneratorVersion == ProfileLimits.ManualGeneratorVersion;

    /// <summary>Returns <see langword="true"/> if generator version, seed and rounds are all equal.</summary>
    /// <param name="other">The profile to compare with.</param>
    public bool Equals(CipherProfile? other) =>
        other is not null
        && (ReferenceEquals(this, other)
            || (GeneratorVersion == other.GeneratorVersion
                && Seed.AsSpan().SequenceEqual(other.Seed.AsSpan())
                && Rounds.AsSpan().SequenceEqual(other.Rounds.AsSpan())));

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is CipherProfile other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _hashCode;

    /// <summary>Equality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator ==(CipherProfile? left, CipherProfile? right) =>
        left is null ? right is null : left.Equals(right);

    /// <summary>Inequality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator !=(CipherProfile? left, CipherProfile? right) => !(left == right);

    /// <summary>Returns the generator version and counts. Seed bytes are never included.</summary>
    public override string ToString() =>
        $"CipherProfile(gen {GeneratorVersion}, {Rounds.Length} rounds, {TransformationCount} transformations)";
}
