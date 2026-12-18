using DCL.Cryptography.Tests.Transformations;

namespace DCL.Cryptography.Tests.Analysis;

/// <summary>
/// Test-only reference arithmetic and algorithms for M05. They are written from the definitions and never call production field arithmetic or production analysis:
/// field multiplication is carry-less multiplication plus reduction (<see cref="Oracles.Gf"/>), fast products use log tables built from the generator 3 by repeated
/// oracle multiplication, determinants use elimination (production uses Laplace), and the branch number has a third exact method (weights up to two).
/// </summary>
internal static class M05Reference
{
    private static readonly byte[] Exp = new byte[510];
    private static readonly int[] Log = new int[256];

    static M05Reference()
    {
        byte x = 1;
        for (var i = 0; i < 255; i++)
        {
            Exp[i] = x;
            Exp[i + 255] = x;
            Log[x] = i;
            x = Oracles.Gf(x, 3);
        }
    }

    internal static byte Mul(byte a, byte b) => a == 0 || b == 0 ? (byte)0 : Exp[Log[a] + Log[b]];

    internal static byte Inv(byte a) => a == 0 ? throw new DivideByZeroException() : Exp[255 - Log[a]];

    /// <summary>Absolute trace Tr(z) = z + z^2 + z^4 + ... + z^128 (a value in {0, 1}).</summary>
    internal static int Trace(byte z)
    {
        byte sum = 0;
        var p = z;
        for (var i = 0; i < 8; i++)
        {
            sum ^= p;
            p = Mul(p, p);
        }

        return sum;
    }

    /// <summary>Dual-basis map D: field coordinate a to the binary mask m with parity(m AND x) = Tr(a * x) for every byte x (D(a)_k = Tr(a * 2^k)).</summary>
    internal static byte Dual(byte a)
    {
        var mask = 0;
        for (var k = 0; k < 8; k++)
        {
            mask |= Trace(Mul(a, (byte)(1 << k))) << k;
        }

        return (byte)mask;
    }

    internal static byte[] MatVec(byte[] m, byte[] x)
    {
        var y = new byte[4];
        for (var r = 0; r < 4; r++)
        {
            for (var c = 0; c < 4; c++)
            {
                y[r] ^= Mul(m[(4 * r) + c], x[c]);
            }
        }

        return y;
    }

    internal static byte[] Transpose(byte[] m) => Enumerable.Range(0, 16).Select(i => m[(4 * (i % 4)) + (i / 4)]).ToArray();

    internal static int Weight(byte[] v) => v.Count(b => b != 0);

    /// <summary>Determinant of an n x n matrix by Gaussian elimination (characteristic 2).</summary>
    internal static byte Det(byte[] m, int n)
    {
        var a = (byte[])m.Clone();
        byte det = 1;
        for (var col = 0; col < n; col++)
        {
            var pivot = -1;
            for (var r = col; r < n; r++)
            {
                if (a[(n * r) + col] != 0)
                {
                    pivot = r;
                    break;
                }
            }

            if (pivot < 0)
            {
                return 0;
            }

            if (pivot != col)
            {
                for (var c = 0; c < n; c++)
                {
                    (a[(n * pivot) + c], a[(n * col) + c]) = (a[(n * col) + c], a[(n * pivot) + c]);
                }
            }

            det = Mul(det, a[(n * col) + col]);
            var inv = Inv(a[(n * col) + col]);
            for (var r = col + 1; r < n; r++)
            {
                var f = Mul(a[(n * r) + col], inv);
                for (var c = col; c < n; c++)
                {
                    a[(n * r) + c] ^= Mul(f, a[(n * col) + c]);
                }
            }
        }

        return det;
    }

    /// <summary>All 69 square minors of a 4x4 matrix, computed by elimination; true iff all are non-zero.</summary>
    internal static bool AllMinorsNonzero(byte[] m, out int minorCount)
    {
        minorCount = 0;
        var ok = true;
        for (var rm = 1; rm < 16; rm++)
        {
            for (var cm = 1; cm < 16; cm++)
            {
                if (int.PopCount(rm) != int.PopCount(cm))
                {
                    continue;
                }

                var rows = Enumerable.Range(0, 4).Where(i => ((rm >> i) & 1) != 0).ToArray();
                var cols = Enumerable.Range(0, 4).Where(i => ((cm >> i) & 1) != 0).ToArray();
                var sub = new byte[rows.Length * cols.Length];
                for (var i = 0; i < rows.Length; i++)
                {
                    for (var j = 0; j < cols.Length; j++)
                    {
                        sub[(i * cols.Length) + j] = m[(4 * rows[i]) + cols[j]];
                    }
                }

                minorCount++;
                ok &= Det(sub, rows.Length) != 0;
            }
        }

        return ok;
    }

    /// <summary>
    /// Third exact method for the differential branch number of an invertible 4x4 matrix: any pair with wt(x) + wt(Mx) &lt;= 4 has min(wt(x), wt(Mx)) &lt;= 2,
    /// so enumerating all x of weight 1 or 2 for M and for M^-1 finds the minimum whenever it is at most 4; otherwise the branch number is 5.
    /// </summary>
    internal static int BruteBranch(byte[] m)
    {
        var inverse = Invert(m);
        return Math.Min(Scan(m), Scan(inverse));

        static int Scan(byte[] a)
        {
            var best = 5;
            var x = new byte[4];
            for (var i = 0; i < 4; i++)
            {
                for (var vi = 1; vi < 256; vi++)
                {
                    Array.Clear(x);
                    x[i] = (byte)vi;
                    best = Math.Min(best, 1 + Weight(MatVec(a, x)));
                    for (var j = i + 1; j < 4; j++)
                    {
                        for (var vj = 1; vj < 256; vj++)
                        {
                            x[j] = (byte)vj;
                            best = Math.Min(best, 2 + Weight(MatVec(a, x)));
                        }

                        x[j] = 0;
                    }
                }
            }

            return best;
        }
    }

    /// <summary>Inverse by Gauss-Jordan with reference arithmetic (the product is checked against the identity).</summary>
    internal static byte[] Invert(byte[] m)
    {
        var a = (byte[])m.Clone();
        var inv = new byte[16];
        for (var i = 0; i < 4; i++)
        {
            inv[(5 * i)] = 1;
        }

        for (var col = 0; col < 4; col++)
        {
            var pivot = Enumerable.Range(col, 4 - col).First(r => a[(4 * r) + col] != 0);
            for (var c = 0; c < 4; c++)
            {
                (a[(4 * pivot) + c], a[(4 * col) + c]) = (a[(4 * col) + c], a[(4 * pivot) + c]);
                (inv[(4 * pivot) + c], inv[(4 * col) + c]) = (inv[(4 * col) + c], inv[(4 * pivot) + c]);
            }

            var s = Inv(a[(4 * col) + col]);
            for (var c = 0; c < 4; c++)
            {
                a[(4 * col) + c] = Mul(a[(4 * col) + c], s);
                inv[(4 * col) + c] = Mul(inv[(4 * col) + c], s);
            }

            for (var r = 0; r < 4; r++)
            {
                if (r == col || a[(4 * r) + col] == 0)
                {
                    continue;
                }

                var f = a[(4 * r) + col];
                for (var c = 0; c < 4; c++)
                {
                    a[(4 * r) + c] ^= Mul(f, a[(4 * col) + c]);
                    inv[(4 * r) + c] ^= Mul(f, inv[(4 * col) + c]);
                }
            }
        }

        return inv;
    }

    /// <summary>An independently constructed Cauchy matrix: M[i,j] = 1 / (x[i] + y[j]).</summary>
    internal static byte[] Cauchy(byte[] x, byte[] y)
    {
        var m = new byte[16];
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                m[(4 * i) + j] = Inv((byte)(x[i] ^ y[j]));
            }
        }

        return m;
    }

    internal static readonly byte[] AesMixColumns = [2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2];

    internal static readonly byte[] Identity = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
}
