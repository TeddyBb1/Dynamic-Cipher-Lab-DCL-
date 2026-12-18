using System.Numerics;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Analysis;

/// <summary>The outcome of <see cref="BinaryLinearMap128.ExactBranchNumber"/>: the exact value if it is at most the cap, otherwise a proven lower bound.</summary>
/// <param name="Value">The exact branch number if <paramref name="IsExact"/>, otherwise <c>cap + 1</c>, which is a lower bound.</param>
/// <param name="IsExact">Whether <paramref name="Value"/> is exact.</param>
/// <param name="InputWitness">A non-zero input attaining the exact value (zero if not exact).</param>
internal readonly record struct BitLayerBranchResult(int Value, bool IsExact, UInt128 InputWitness);

/// <summary>
/// The 128x128 matrix over GF(2) of a linear layer of the 16-byte state, built by applying real transformations to the 128 one-bit basis vectors. State bit index
/// <c>p = 8 * byte + bit</c> (bit 0 is the least significant). <see cref="Columns"/>[p] is the image of the basis vector <c>e_p</c> (bit <c>o</c> of it is set iff output
/// bit <c>o</c> depends on input bit <c>p</c>). Research code, separate from encryption and decoding. Immutable and thread-safe.
/// </summary>
internal sealed class BinaryLinearMap128
{
    /// <summary>Number of state bits.</summary>
    internal const int Bits = 128;

    /// <summary>Number of state bytes.</summary>
    internal const int Bytes = 16;

    /// <summary>The largest cap accepted by <see cref="ExactBranchNumber"/>; a larger search would be a denial-of-service risk for an internal caller (finding L-1 of the security review).</summary>
    internal const int MaxCap = 8;

    private static readonly int[][] MasksByPopCount = BuildMasksByPopCount();
    private readonly UInt128[] _columns;
    private UInt128[]? _rows;
    private readonly object _rowsLock = new();

    private BinaryLinearMap128(UInt128[] columns)
    {
        _columns = columns;
    }

    /// <summary>Gets a copy of the columns: image of each basis vector.</summary>
    internal UInt128[] Columns => (UInt128[])_columns.Clone();

    /// <summary>Gets a copy of the rows: bit <c>p</c> of row <c>o</c> is set iff output bit <c>o</c> depends on input bit <c>p</c>.</summary>
    internal UInt128[] Rows => (UInt128[])GetRows().Clone();

    /// <summary>Builds the map of the given linear transformations applied in order (their <c>Forward</c>). The transformations must be linear (not translations or S-boxes).</summary>
    internal static BinaryLinearMap128 FromTransformations(IReadOnlyList<IReversibleTransformation> stages)
    {
        ArgumentNullException.ThrowIfNull(stages);
        var columns = new UInt128[Bits];
        Span<byte> state = stackalloc byte[Bytes];
        for (var p = 0; p < Bits; p++)
        {
            state.Clear();
            state[p / 8] = (byte)(1 << (p % 8));
            foreach (var stage in stages)
            {
                stage.Forward(state);
            }

            columns[p] = Pack(state);
        }

        return new BinaryLinearMap128(columns);
    }

    /// <summary>
    /// The linear layer of one round: its <c>PermuteBytes</c>, <c>RotateWords32</c> and <c>MixColumnsGf256</c> descriptors in the profile's actual order. <c>XorRoundKey</c> (a translation)
    /// and <c>SubstituteBytes</c> (nonlinear) are not part of the linear layer.
    /// </summary>
    internal static BinaryLinearMap128 FromRound(RoundDefinition round)
    {
        ArgumentNullException.ThrowIfNull(round);
        var stages = new List<IReversibleTransformation>();
        foreach (var descriptor in round.Transformations)
        {
            switch (descriptor.Type)
            {
                case TransformationType.PermuteBytes:
                    stages.Add(new PermuteBytesTransformation(descriptor.Parameters.AsSpan()));
                    break;
                case TransformationType.RotateWords32:
                    stages.Add(new RotateWords32Transformation(descriptor.Parameters.AsSpan()));
                    break;
                case TransformationType.MixColumnsGf256:
                    stages.Add(new MixColumnsGf256Transformation(descriptor.Parameters.AsSpan()));
                    break;
                default:
                    break;
            }
        }

        return FromTransformations(stages);
    }

    /// <summary>Wraps an explicit set of columns (for tests and toy layers).</summary>
    internal static BinaryLinearMap128 FromColumns(ReadOnlySpan<UInt128> columns)
    {
        if (columns.Length != Bits)
        {
            throw new ArgumentException("There must be 128 columns.", nameof(columns));
        }

        return new BinaryLinearMap128(columns.ToArray());
    }

    /// <summary>The transpose: binary masks propagate through it (linear cryptanalysis).</summary>
    internal BinaryLinearMap128 Transpose() => new((UInt128[])GetRows().Clone());

    /// <summary>Applies the map to a 128-bit vector.</summary>
    internal UInt128 Apply(UInt128 x)
    {
        UInt128 result = 0;
        for (var p = 0; p < Bits; p++)
        {
            if (((x >> p) & 1) != 0)
            {
                result ^= _columns[p];
            }
        }

        return result;
    }

    /// <summary>Gets the GF(2) rank (128 iff invertible).</summary>
    internal int Rank => RankOf(_columns);

    /// <summary>Gets whether the map is invertible.</summary>
    internal bool IsInvertible => Rank == Bits;

    /// <summary>Number of non-zero bytes of a 128-bit vector.</summary>
    internal static int ByteWeight(UInt128 x)
    {
        var weight = 0;
        for (var b = 0; b < Bytes; b++)
        {
            if (((x >> (8 * b)) & 0xFF) != 0)
            {
                weight++;
            }
        }

        return weight;
    }

    /// <summary>Converts a 16-byte state to the 128-bit vector (bit <c>8 * byte + bit</c>).</summary>
    internal static UInt128 Pack(ReadOnlySpan<byte> state)
    {
        UInt128 v = 0;
        for (var b = 0; b < Bytes; b++)
        {
            v |= (UInt128)state[b] << (8 * b);
        }

        return v;
    }

    /// <summary>
    /// The byte dependency matrix: entry <c>[i]</c> is a 16-bit mask whose bit <c>j</c> is set iff some output bit of byte <c>i</c> depends on some input bit of byte <c>j</c>.
    /// For a single linear layer this is the actual dependency, not a potential one.
    /// </summary>
    internal ushort[] ByteDependency()
    {
        var rows = GetRows();
        var dep = new ushort[Bytes];
        for (var i = 0; i < Bytes; i++)
        {
            for (var bit = 0; bit < 8; bit++)
            {
                var row = rows[(8 * i) + bit];
                for (var j = 0; j < Bytes; j++)
                {
                    if (((row >> (8 * j)) & 0xFF) != 0)
                    {
                        dep[i] |= (ushort)(1 << j);
                    }
                }
            }
        }

        return dep;
    }

    /// <summary>Number of set bits of the bit dependency matrix.</summary>
    internal int BitDependencyCount
    {
        get
        {
            var count = 0;
            foreach (var c in _columns)
            {
                count += (int)UInt128.PopCount(c);
            }

            return count;
        }
    }

    /// <summary>
    /// For every input byte <c>i</c> and weight <c>w</c>, the number of the 255 non-zero single-byte inputs <c>x</c> (value in byte <c>i</c>) whose image has byte weight <c>w</c>.
    /// The result is <c>[16][17]</c>. The minimum weight per input byte is an UPPER bound for the unrestricted minimum, not a branch number.
    /// </summary>
    internal int[][] SingleByteWeightHistogram()
    {
        var histogram = new int[Bytes][];
        for (var i = 0; i < Bytes; i++)
        {
            histogram[i] = new int[Bytes + 1];
            for (var value = 1; value < 256; value++)
            {
                histogram[i][ByteWeight(Apply((UInt128)value << (8 * i)))]++;
            }
        }

        return histogram;
    }

    /// <summary>Per input byte, the minimum image byte weight over its 255 non-zero values (see <see cref="SingleByteWeightHistogram"/>).</summary>
    internal int[] SingleByteMinimumWeights()
    {
        var histogram = SingleByteWeightHistogram();
        var min = new int[Bytes];
        for (var i = 0; i < Bytes; i++)
        {
            min[i] = Array.FindIndex(histogram[i], c => c > 0);
        }

        return min;
    }

    /// <summary>
    /// The exact byte-weight differential branch number <c>min over x != 0 of wt(x) + wt(Lx)</c> if it is at most <paramref name="cap"/>; otherwise the proven lower bound
    /// <c>cap + 1</c>. A non-zero <c>x</c> supported in the byte set <c>I</c> with <c>Lx</c> supported in <c>J</c> exists iff <c>rank_GF2(L[bits(J^c), bits(I)]) &lt; 8|I|</c>
    /// (same proof as over GF(2^8)); byte-set pairs are enumerated by increasing <c>|I| + |J|</c>. Requires an invertible map (so <c>J</c> is non-empty).
    /// </summary>
    /// <param name="cap">The largest total weight searched, 2 to <see cref="MaxCap"/>. The work grows quickly: <c>PairCount(5)</c> is about 2.3 x 10^5 byte-set pairs and <c>PairCount(8)</c> about 5 x 10^7, each needing a small GF(2) elimination.</param>
    internal BitLayerBranchResult ExactBranchNumber(int cap)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(cap, 2);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(cap, MaxCap);
        if (!IsInvertible)
        {
            throw new InvalidOperationException("The map must be invertible.");
        }

        for (var total = 2; total <= cap; total++)
        {
            for (var inputSize = 1; inputSize < total; inputSize++)
            {
                foreach (var im in MasksByPopCount[inputSize])
                {
                    var columnBits = ExpandBytes(im);
                    foreach (var jm in MasksByPopCount[total - inputSize])
                    {
                        var rowBits = ~ExpandBytes(jm); // rows of J^c
                        var x = FindKernel(columnBits, rowBits);
                        if (x != 0)
                        {
                            return new BitLayerBranchResult(total, true, x);
                        }
                    }
                }
            }
        }

        return new BitLayerBranchResult(cap + 1, false, 0);
    }

    /// <summary>Returns the byte-set pair count enumerated for totals up to <paramref name="cap"/> (cost estimate).</summary>
    internal static long PairCount(int cap)
    {
        long count = 0;
        for (var total = 2; total <= cap; total++)
        {
            for (var i = 1; i < total; i++)
            {
                count += (long)MasksByPopCount[i].Length * MasksByPopCount[total - i].Length;
            }
        }

        return count;
    }

    /// <summary>
    /// Finds a non-zero <c>x</c> supported on the bit set <paramref name="inputBits"/> with <c>(Lx) AND rowBits == 0</c>, or returns 0. The columns of the submatrix are
    /// reduced incrementally, tracking which basis combination produced a zero vector.
    /// </summary>
    internal UInt128 FindKernel(UInt128 inputBits, UInt128 rowBits)
    {
        Span<UInt128> basis = stackalloc UInt128[Bits];
        Span<UInt128> combo = stackalloc UInt128[Bits];
        Span<bool> used = stackalloc bool[Bits];
        used.Clear();
        for (var p = 0; p < Bits; p++)
        {
            if (((inputBits >> p) & 1) == 0)
            {
                continue;
            }

            var v = _columns[p] & rowBits;
            UInt128 c = UInt128.One << p;
            while (v != 0)
            {
                var lead = Bits - 1 - (int)UInt128.LeadingZeroCount(v);
                if (!used[lead])
                {
                    used[lead] = true;
                    basis[lead] = v;
                    combo[lead] = c;
                    break;
                }

                v ^= basis[lead];
                c ^= combo[lead];
            }

            if (v == 0)
            {
                return c;
            }
        }

        return 0;
    }

    private static int RankOf(UInt128[] vectors)
    {
        Span<UInt128> basis = stackalloc UInt128[Bits];
        Span<bool> used = stackalloc bool[Bits];
        used.Clear();
        var rank = 0;
        foreach (var original in vectors)
        {
            var v = original;
            while (v != 0)
            {
                var lead = Bits - 1 - (int)UInt128.LeadingZeroCount(v);
                if (!used[lead])
                {
                    used[lead] = true;
                    basis[lead] = v;
                    rank++;
                    break;
                }

                v ^= basis[lead];
            }
        }

        return rank;
    }

    private UInt128[] GetRows()
    {
        // Built once under a lock and published after it is complete (finding I-1): the cached array is never modified afterwards.
        lock (_rowsLock)
        {
            if (_rows is not null)
            {
                return _rows;
            }

            var rows = new UInt128[Bits];
            for (var p = 0; p < Bits; p++)
            {
                for (var o = 0; o < Bits; o++)
                {
                    if (((_columns[p] >> o) & 1) != 0)
                    {
                        rows[o] |= UInt128.One << p;
                    }
                }
            }

            _rows = rows;
            return rows;
        }
    }

    private static UInt128 ExpandBytes(int byteMask)
    {
        UInt128 bits = 0;
        for (var b = 0; b < Bytes; b++)
        {
            if (((byteMask >> b) & 1) != 0)
            {
                bits |= (UInt128)0xFF << (8 * b);
            }
        }

        return bits;
    }

    private static int[][] BuildMasksByPopCount()
    {
        var lists = new List<int>[Bytes + 1];
        for (var k = 0; k <= Bytes; k++)
        {
            lists[k] = [];
        }

        for (var m = 0; m < (1 << Bytes); m++)
        {
            lists[BitOperations.PopCount((uint)m)].Add(m);
        }

        return [.. lists.Select(l => l.ToArray())];
    }
}
