using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>SubstituteBytes</c>: <c>s[i] = P[s[i]]</c> for every state byte, where <c>P</c> is a non-identity permutation of 0..255.
/// The inverse table <c>Q</c> (<c>Q[P[x]] = x</c>) is built once at construction. Table lookups are not constant-time (accepted research non-goal).
/// Immutable and thread-safe; <c>Forward</c> and <c>Inverse</c> allocate nothing.
/// </summary>
public sealed class SubstituteBytesTransformation : IReversibleTransformation
{
    private readonly byte[] _table;
    private readonly byte[] _inverseTable;

    /// <summary>Creates the transformation and copies <paramref name="table"/>.</summary>
    /// <param name="table">256 bytes forming a non-identity permutation of 0..255.</param>
    /// <exception cref="ArgumentException">The length is not 256, the table is not a permutation, or it is the identity.</exception>
    public SubstituteBytesTransformation(ReadOnlySpan<byte> table)
    {
        TransformationGuard.RequireParameterLength(TransformationType.SubstituteBytes, table, nameof(table));

        // Snapshot first, then validate and derive from that exact snapshot (concurrent mutation of the caller's span during the copy is unsupported).
        _table = table.ToArray();
        TransformationGuard.RequireNoError(ProfileValidator.CheckPermutation(_table, 256, "parameters"), nameof(table));
        _inverseTable = new byte[256];
        for (var i = 0; i < 256; i++)
        {
            _inverseTable[_table[i]] = (byte)i;
        }
    }

    /// <inheritdoc />
    public void Forward(Span<byte> state) => Apply(state, _table);

    /// <inheritdoc />
    public void Inverse(Span<byte> state) => Apply(state, _inverseTable);

    /// <summary>Returns the type name only; table bytes are never printed.</summary>
    public override string ToString() => nameof(SubstituteBytesTransformation);

    private static void Apply(Span<byte> state, byte[] table)
    {
        TransformationGuard.RequireBlock(state);
        for (var i = 0; i < state.Length; i++)
        {
            state[i] = table[state[i]];
        }
    }
}
