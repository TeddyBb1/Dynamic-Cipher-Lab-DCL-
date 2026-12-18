using System.Numerics;

namespace DCL.Cryptography.Analysis;

/// <summary>
/// Exact, integer-only analysis of an 8-bit substitution table, independent of the cipher pipeline and of structural profile validation.
/// <para>
/// Definitions (S is a table of 256 bytes; x, a, b are bytes; <c>a.x</c> is <c>parity(a AND x)</c>):
/// <list type="bullet">
/// <item><b>DDT</b>: <c>DDT[a,b] = #{x : S(x XOR a) XOR S(x) = b}</c>. Differential uniformity <c>delta = max DDT[a,b]</c> over <c>a != 0</c>. A probability would be <c>DDT/256</c>; it is never computed here.</item>
/// <item><b>Walsh coefficient</b>: <c>W[a,b] = sum_x (-1)^(a.x XOR b.S(x))</c>, an integer in <c>[-256, 256]</c>. Not a correlation (<c>W/256</c>) and not a probability.</item>
/// <item><b>LAT</b>: <c>LAT[a,b] = W[a,b] / 2</c> (the bias numerator: <c>#{x : a.x = b.S(x)} - 128</c>). <c>W</c> is always even for 8-bit tables.</item>
/// <item><b>Nonlinearity</b>: <c>NL = 128 - max |W[a,b]| / 2</c> over all <c>a</c> and all <c>b != 0</c>. The mask <c>b = 0</c> is excluded because it tests the constant-zero component, <c>W[0,0] = 256</c>.</item>
/// <item><b>Algebraic degree</b>: the maximum, over component masks <c>b != 0</c>, of the degree of the algebraic normal form of <c>x -> b.S(x)</c> (Moebius transform).</item>
/// </list>
/// </para>
/// Stateless and thread-safe. Large result tables are allocated per call and never shared.
/// </summary>
internal static class SBoxAnalyzer
{
    /// <summary>The table size.</summary>
    internal const int Size = 256;

    /// <summary>Returns <see langword="true"/> if <paramref name="table"/> has 256 entries and is a permutation of 0..255.</summary>
    internal static bool IsBijective(ReadOnlySpan<byte> table)
    {
        if (table.Length != Size)
        {
            return false;
        }

        Span<bool> seen = stackalloc bool[Size];
        seen.Clear(); // D-08: stackalloc memory is not guaranteed to be zeroed (e.g. under SkipLocalsInit); this buffer is read before it is written.
        foreach (var value in table)
        {
            if (seen[value])
            {
                return false;
            }

            seen[value] = true;
        }

        return true;
    }

    /// <summary>Computes the full 256x256 DDT, row-major (<c>[a * 256 + b]</c>).</summary>
    internal static int[] ComputeDdt(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        var ddt = new int[Size * Size];
        for (var a = 0; a < Size; a++)
        {
            for (var x = 0; x < Size; x++)
            {
                ddt[(a * Size) + (table[x ^ a] ^ table[x])]++;
            }
        }

        return ddt;
    }

    /// <summary>Differential uniformity <c>max DDT[a,b]</c> over <c>a != 0</c>.</summary>
    internal static int DifferentialUniformity(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        Span<int> row = stackalloc int[Size];
        var delta = 0;
        for (var a = 1; a < Size; a++)
        {
            row.Clear();
            for (var x = 0; x < Size; x++)
            {
                row[table[x ^ a] ^ table[x]]++;
            }

            foreach (var count in row)
            {
                delta = Math.Max(delta, count);
            }
        }

        return delta;
    }

    /// <summary>
    /// Computes the full Walsh spectrum <c>W[a,b]</c>, row-major (<c>[a * 256 + b]</c>), with one fast Walsh-Hadamard transform per output mask <c>b</c>:
    /// the transform of <c>x -> (-1)^(b.S(x))</c> evaluated at <c>a</c> is <c>W[a,b]</c>.
    /// </summary>
    internal static int[] ComputeWalshSpectrum(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        var spectrum = new int[Size * Size];
        Span<int> f = stackalloc int[Size];
        for (var b = 0; b < Size; b++)
        {
            for (var x = 0; x < Size; x++)
            {
                f[x] = 1 - (2 * (BitOperations.PopCount((uint)(b & table[x])) & 1));
            }

            WalshHadamard(f);
            for (var a = 0; a < Size; a++)
            {
                spectrum[(a * Size) + b] = f[a];
            }
        }

        return spectrum;
    }

    /// <summary>Computes the LAT, <c>W[a,b] / 2</c> for every entry, row-major.</summary>
    internal static int[] ComputeLat(ReadOnlySpan<byte> table)
    {
        var lat = ComputeWalshSpectrum(table);
        for (var i = 0; i < lat.Length; i++)
        {
            lat[i] /= 2;
        }

        return lat;
    }

    /// <summary>The largest <c>|W[a,b]|</c> over all <c>a</c> and all <c>b != 0</c>.</summary>
    internal static int MaxAbsWalsh(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        Span<int> f = stackalloc int[Size];
        var max = 0;
        for (var b = 1; b < Size; b++)
        {
            for (var x = 0; x < Size; x++)
            {
                f[x] = 1 - (2 * (BitOperations.PopCount((uint)(b & table[x])) & 1));
            }

            WalshHadamard(f);
            foreach (var w in f)
            {
                max = Math.Max(max, Math.Abs(w));
            }
        }

        return max;
    }

    /// <summary>Vectorial nonlinearity <c>128 - max|W| / 2</c> over <c>b != 0</c>.</summary>
    internal static int Nonlinearity(ReadOnlySpan<byte> table) => (Size / 2) - (MaxAbsWalsh(table) / 2);

    /// <summary>Vectorial algebraic degree: the maximum degree of any non-zero linear combination of the output bits, via the Boolean Moebius transform.</summary>
    internal static int AlgebraicDegree(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        Span<byte> anf = stackalloc byte[Size];
        var degree = 0;
        for (var b = 1; b < Size; b++)
        {
            for (var x = 0; x < Size; x++)
            {
                anf[x] = (byte)(BitOperations.PopCount((uint)(b & table[x])) & 1);
            }

            for (var h = 1; h < Size; h <<= 1)
            {
                for (var i = 0; i < Size; i += h << 1)
                {
                    for (var j = i; j < i + h; j++)
                    {
                        anf[j + h] ^= anf[j];
                    }
                }
            }

            for (var m = 0; m < Size; m++)
            {
                if (anf[m] != 0)
                {
                    degree = Math.Max(degree, BitOperations.PopCount((uint)m));
                }
            }
        }

        return degree;
    }

    /// <summary>Counts <c>x</c> with <c>S(x) = x</c>.</summary>
    internal static int FixedPoints(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        var count = 0;
        for (var x = 0; x < Size; x++)
        {
            if (table[x] == x)
            {
                count++;
            }
        }

        return count;
    }

    /// <summary>Returns the cycle lengths of the permutation in ascending order (fixed points are cycles of length 1). The table must be bijective.</summary>
    internal static int[] CycleLengths(ReadOnlySpan<byte> table)
    {
        if (!IsBijective(table))
        {
            throw new ArgumentException("The table must be a permutation of 0..255.", nameof(table));
        }

        Span<bool> seen = stackalloc bool[Size];
        seen.Clear(); // D-08: stackalloc memory is not guaranteed to be zeroed (e.g. under SkipLocalsInit); this buffer is read before it is written.
        var lengths = new List<int>();
        for (var start = 0; start < Size; start++)
        {
            if (seen[start])
            {
                continue;
            }

            var length = 0;
            for (var y = start; !seen[y]; y = table[y])
            {
                seen[y] = true;
                length++;
            }

            lengths.Add(length);
        }

        lengths.Sort();
        return [.. lengths];
    }

    /// <summary>Computes every scalar metric of <paramref name="table"/>.</summary>
    internal static SBoxMetrics Analyze(ReadOnlySpan<byte> table)
    {
        RequireTable(table);
        var cycles = IsBijective(table) ? CycleLengths(table) : [];
        return new SBoxMetrics(
            IsBijective(table),
            DifferentialUniformity(table),
            Nonlinearity(table),
            AlgebraicDegree(table),
            FixedPoints(table),
            cycles);
    }

    /// <summary>In-place unnormalised fast Walsh-Hadamard transform of 256 integers: <c>F[a] = sum_x (-1)^(a.x) f[x]</c>.</summary>
    internal static void WalshHadamard(Span<int> values)
    {
        if (values.Length != Size)
        {
            throw new ArgumentException("The transform length must be 256.", nameof(values));
        }

        for (var h = 1; h < Size; h <<= 1)
        {
            for (var i = 0; i < Size; i += h << 1)
            {
                for (var j = i; j < i + h; j++)
                {
                    var x = values[j];
                    var y = values[j + h];
                    values[j] = x + y;
                    values[j + h] = x - y;
                }
            }
        }
    }

    private static void RequireTable(ReadOnlySpan<byte> table)
    {
        if (table.Length != Size)
        {
            throw new ArgumentException($"A substitution table has exactly {Size} entries; found {table.Length}.", nameof(table));
        }
    }
}

/// <summary>The scalar metrics of one substitution table. <see cref="CycleLengths"/> is empty if the table is not bijective.</summary>
internal sealed record SBoxMetrics(bool Bijective, int DifferentialUniformity, int Nonlinearity, int AlgebraicDegree, int FixedPoints, int[] CycleLengths);
