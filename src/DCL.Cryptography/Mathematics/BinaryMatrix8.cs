namespace DCL.Cryptography.Mathematics;

/// <summary>
/// An 8x8 matrix over GF(2), stored as eight row-mask bytes. Bit 0 is the least significant bit.
/// Output bit <c>i</c> of <see cref="Apply"/> equals <c>parity(rowMask[i] AND input)</c>. Immutable.
/// </summary>
internal readonly struct BinaryMatrix8 : IEquatable<BinaryMatrix8>
{
    /// <summary>The number of rows (and columns).</summary>
    internal const int Size = 8;

    private readonly ulong _packed; // row i occupies bits 8*i .. 8*i+7

    private BinaryMatrix8(ulong packed) => _packed = packed;

    /// <summary>Gets the identity matrix (row <c>i</c> = <c>1 &lt;&lt; i</c>).</summary>
    internal static BinaryMatrix8 Identity { get; } = new(0x8040201008040201UL);

    /// <summary>Creates a matrix from exactly eight row masks.</summary>
    /// <exception cref="ArgumentException">The span does not have 8 elements.</exception>
    internal static BinaryMatrix8 FromRows(ReadOnlySpan<byte> rows)
    {
        if (rows.Length != Size)
        {
            throw new ArgumentException($"A matrix needs exactly {Size} row masks; found {rows.Length}.", nameof(rows));
        }

        ulong packed = 0;
        for (var i = 0; i < Size; i++)
        {
            packed |= (ulong)rows[i] << (8 * i);
        }

        return new BinaryMatrix8(packed);
    }

    /// <summary>Gets the mask of row <paramref name="index"/>.</summary>
    internal byte Row(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Size);
        return (byte)(_packed >> (8 * index));
    }

    /// <summary>Copies the eight row masks into <paramref name="destination"/>.</summary>
    internal void CopyRowsTo(Span<byte> destination)
    {
        for (var i = 0; i < Size; i++)
        {
            destination[i] = Row(i);
        }
    }

    /// <summary>Returns the matrix-vector product: bit <c>i</c> of the result is <c>parity(Row(i) AND input)</c>.</summary>
    internal byte Apply(byte input)
    {
        var result = 0;
        for (var i = 0; i < Size; i++)
        {
            result |= (System.Numerics.BitOperations.PopCount((uint)(Row(i) & input)) & 1) << i;
        }

        return (byte)result;
    }

    /// <summary>Gets the rank over GF(2), by Gaussian elimination on a copy.</summary>
    internal int Rank
    {
        get
        {
            Span<byte> r = stackalloc byte[Size];
            CopyRowsTo(r);
            var rank = 0;
            for (var bit = 0; bit < Size && rank < Size; bit++)
            {
                var pivot = -1;
                for (var i = rank; i < Size; i++)
                {
                    if (((r[i] >> bit) & 1) != 0)
                    {
                        pivot = i;
                        break;
                    }
                }

                if (pivot < 0)
                {
                    continue;
                }

                (r[rank], r[pivot]) = (r[pivot], r[rank]);
                for (var i = 0; i < Size; i++)
                {
                    if (i != rank && ((r[i] >> bit) & 1) != 0)
                    {
                        r[i] ^= r[rank];
                    }
                }

                rank++;
            }

            return rank;
        }
    }

    /// <summary>Gets a value indicating whether the matrix is invertible (rank 8).</summary>
    internal bool IsInvertible => Rank == Size;

    /// <inheritdoc />
    public bool Equals(BinaryMatrix8 other) => _packed == other._packed;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is BinaryMatrix8 other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _packed.GetHashCode();
}
