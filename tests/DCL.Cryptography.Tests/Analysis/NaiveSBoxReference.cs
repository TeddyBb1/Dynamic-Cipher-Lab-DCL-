namespace DCL.Cryptography.Tests.Analysis;

/// <summary>
/// Deliberately naive, definition-by-definition S-box metrics used only to cross-check the optimised analyser. It uses no transform: every quantity is a direct
/// sum or count from its mathematical definition. Slow (about 17 million operations for a full spectrum), which is acceptable for selected tables.
/// </summary>
internal static class NaiveSBoxReference
{
    internal static int Parity(int v)
    {
        var p = 0;
        for (; v != 0; v >>= 1)
        {
            p ^= v & 1;
        }

        return p;
    }

    /// <summary>W[a,b] = sum over x of (-1)^(parity(a AND x) XOR parity(b AND S(x))).</summary>
    internal static int Walsh(byte[] s, int a, int b)
    {
        var sum = 0;
        for (var x = 0; x < 256; x++)
        {
            sum += (Parity(a & x) ^ Parity(b & s[x])) == 0 ? 1 : -1;
        }

        return sum;
    }

    internal static int Ddt(byte[] s, int a, int b)
    {
        var count = 0;
        for (var x = 0; x < 256; x++)
        {
            if ((s[x ^ a] ^ s[x]) == b)
            {
                count++;
            }
        }

        return count;
    }

    internal static int DifferentialUniformity(byte[] s)
    {
        var best = 0;
        for (var a = 1; a < 256; a++)
        {
            for (var b = 0; b < 256; b++)
            {
                best = Math.Max(best, Ddt(s, a, b));
            }
        }

        return best;
    }

    internal static int Nonlinearity(byte[] s)
    {
        var best = 0;
        for (var a = 0; a < 256; a++)
        {
            for (var b = 1; b < 256; b++)
            {
                best = Math.Max(best, Math.Abs(Walsh(s, a, b)));
            }
        }

        return 128 - (best / 2);
    }

    /// <summary>Degree of the component b.S via the ANF coefficient definition c_m = XOR of f(x) over all x that are submasks of m.</summary>
    internal static int Degree(byte[] s)
    {
        var degree = 0;
        for (var b = 1; b < 256; b++)
        {
            for (var m = 0; m < 256; m++)
            {
                var c = 0;
                for (var x = 0; x < 256; x++)
                {
                    if ((x & m) == x)
                    {
                        c ^= Parity(b & s[x]);
                    }
                }

                if (c == 1)
                {
                    degree = Math.Max(degree, System.Numerics.BitOperations.PopCount((uint)m));
                }
            }
        }

        return degree;
    }

    /// <summary>The AES S-box built from its definition: multiplicative inverse in GF(2^8) (modulus 0x11B), then the affine map with constant 0x63.</summary>
    internal static byte[] AesFromDefinition()
    {
        var table = new byte[256];
        for (var x = 0; x < 256; x++)
        {
            var inverse = 0;
            for (var y = 1; y < 256 && x != 0; y++)
            {
                if (Multiply(x, y) == 1)
                {
                    inverse = y;
                    break;
                }
            }

            var result = 0x63;
            for (var shift = 0; shift < 5; shift++)
            {
                result ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF;
            }

            table[x] = (byte)result;
        }

        return table;
    }

    internal static int Multiply(int a, int b)
    {
        var product = 0;
        for (var i = 0; i < 8; i++)
        {
            if ((b & 1) != 0)
            {
                product ^= a;
            }

            a <<= 1;
            if ((a & 0x100) != 0)
            {
                a ^= 0x11B;
            }

            b >>= 1;
        }

        return product;
    }

    /// <summary>Rank over GF(2) by enumerating the row space: the span has exactly 2^rank elements.</summary>
    internal static int RankBySpan(byte[] rows)
    {
        var span = new HashSet<int> { 0 };
        foreach (var row in rows)
        {
            foreach (var element in span.ToArray())
            {
                span.Add(element ^ row);
            }
        }

        return (int)Math.Log2(span.Count);
    }

    /// <summary>Matrix-vector product written separately from the library: bit i of the result is the parity of (rows[i] AND x).</summary>
    internal static byte Apply(byte[] rows, byte x)
    {
        var result = 0;
        for (var i = 0; i < 8; i++)
        {
            result |= Parity(rows[i] & x) << i;
        }

        return (byte)result;
    }

    /// <summary>S(x) = B(AES(A(x) XOR u)) XOR v, written separately from the library.</summary>
    internal static byte[] Affine(byte[] a, byte u, byte[] b, byte v)
    {
        var aes = AesFromDefinition();
        var table = new byte[256];
        for (var x = 0; x < 256; x++)
        {
            table[x] = (byte)(Apply(b, aes[Apply(a, (byte)x) ^ u]) ^ v);
        }

        return table;
    }
}
