using System.Collections.Immutable;

namespace DCL.Cryptography.Domain;

/// <summary>
/// One transformation of a profile: a catalogue type and its parameter bytes. Immutable, with element-wise equality.
/// The constructor does not check the type or the parameter length; <see cref="Validation.ProfileValidator"/> does.
/// </summary>
public sealed class TransformationDescriptor : IEquatable<TransformationDescriptor>
{
    private readonly int _hashCode;

    /// <summary>Creates a descriptor and copies <paramref name="parameters"/>.</summary>
    /// <param name="type">The transformation type code.</param>
    /// <param name="parameters">The parameter bytes; an empty span is allowed (for example for <see cref="TransformationType.XorRoundKey"/>).</param>
    public TransformationDescriptor(TransformationType type, ReadOnlySpan<byte> parameters)
    {
        // Copy first and hash the private copy only: the caller's memory may be changed by another thread at any time.
        var copy = ImmutableArray.Create(parameters);

        Type = type;
        Parameters = copy;

        var hash = default(HashCode);
        hash.Add(type);
        hash.AddBytes(copy.AsSpan());
        _hashCode = hash.ToHashCode();
    }

    /// <summary>Gets the transformation type code.</summary>
    public TransformationType Type { get; }

    /// <summary>Gets the parameter bytes (a private copy). The meaning depends on <see cref="Type"/>.</summary>
    public ImmutableArray<byte> Parameters { get; }

    /// <summary>Returns <see langword="true"/> if both descriptors have the same type and the same parameter bytes.</summary>
    /// <param name="other">The descriptor to compare with.</param>
    public bool Equals(TransformationDescriptor? other) =>
        other is not null
        && (ReferenceEquals(this, other)
            || (Type == other.Type
                && Parameters.AsSpan().SequenceEqual(other.Parameters.AsSpan())));

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is TransformationDescriptor other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _hashCode;

    /// <summary>Equality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator ==(TransformationDescriptor? left, TransformationDescriptor? right) =>
        left is null ? right is null : left.Equals(right);

    /// <summary>Inequality operator.</summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    public static bool operator !=(TransformationDescriptor? left, TransformationDescriptor? right) => !(left == right);

    /// <summary>Returns the type and the parameter count. Parameter bytes are never included.</summary>
    public override string ToString() => $"{Type}[{Parameters.Length}]";
}
