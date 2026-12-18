using System.Collections.Immutable;

namespace DCL.Cryptography.Domain;

/// <summary>
/// An ordered group of transformations. Rounds add no semantics of their own; they group transformations for analysis.
/// Immutable, with element-wise equality. The transformation count is checked by <see cref="Validation.ProfileValidator"/>.
/// </summary>
public sealed class RoundDefinition : IEquatable<RoundDefinition>
{
    private readonly int _hashCode;

    /// <summary>Creates a round and copies <paramref name="transformations"/>.</summary>
    /// <param name="transformations">The transformations in application order.</param>
    /// <exception cref="ArgumentException">An element is <see langword="null"/>.</exception>
    public RoundDefinition(params ReadOnlySpan<TransformationDescriptor> transformations)
    {
        // Copy first, then check and hash the private copy only: the caller's memory may be changed by another thread at any time.
        var copy = ImmutableArray.Create(transformations);

        foreach (var item in copy)
        {
            if (item is null)
            {
                throw new ArgumentException("A transformation must not be null.", nameof(transformations));
            }
        }

        Transformations = copy;

        var hash = default(HashCode);
        foreach (var item in copy)
        {
            hash.Add(item);
        }

        _hashCode = hash.ToHashCode();
    }

    /// <summary>Gets the transformations in application order (a private copy).</summary>
    public ImmutableArray<TransformationDescriptor> Transformations { get; }

    /// <summary>Returns <see langword="true"/> if both rounds contain equal transformations in the same order.</summary>
    /// <param name="other">The round to compare with.</param>
    public bool Equals(RoundDefinition? other) =>
        other is not null
        && (ReferenceEquals(this, other)
            || Transformations.AsSpan().SequenceEqual(other.Transformations.AsSpan()));

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is RoundDefinition other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _hashCode;

    /// <summary>Equality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator ==(RoundDefinition? left, RoundDefinition? right) =>
        left is null ? right is null : left.Equals(right);

    /// <summary>Inequality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator !=(RoundDefinition? left, RoundDefinition? right) => !(left == right);

    /// <summary>Returns the number of transformations.</summary>
    public override string ToString() => $"Round[{Transformations.Length}]";
}
