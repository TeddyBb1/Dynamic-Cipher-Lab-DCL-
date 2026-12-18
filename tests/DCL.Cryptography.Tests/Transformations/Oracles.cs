namespace DCL.Cryptography.Tests.Transformations;

/// <summary>
/// Independent reference implementations used as test oracles. They are written from the definitions in the specification with different
/// algorithms from the production code, and they never call production arithmetic.
/// </summary>
internal static class Oracles
{
    /// <summary>GF(2^8) product by carry-less polynomial multiplication followed by reduction modulo x^8+x^4+x^3+x+1 (0x11B). Differs from the production shift-and-add loop.</summary>
    public static byte Gf(int a, int b)
    {
        var product = 0;
        for (var i = 0; i < 8; i++)
        {
            if (((b >> i) & 1) != 0)
            {
                product ^= a << i;
            }
        }

        for (var bit = 14; bit >= 8; bit--)
        {
            if (((product >> bit) & 1) != 0)
            {
                product ^= 0x11B << (bit - 8);
            }
        }

        return (byte)product;
    }

    /// <summary>Multiplicative inverse by exhaustive search.</summary>
    public static byte GfInverse(byte a)
    {
        for (var b = 1; b < 256; b++)
        {
            if (Gf(a, b) == 1)
            {
                return (byte)b;
            }
        }

        throw new ArgumentOutOfRangeException(nameof(a));
    }

    public static byte[] Substitute(byte[] table, byte[] state) => state.Select(b => table[b]).ToArray();

    public static byte[] SubstituteInverse(byte[] table, byte[] state) =>
        state.Select(b => (byte)Array.IndexOf(table, b)).ToArray();

    /// <summary>out[i] = in[p[i]].</summary>
    public static byte[] Permute(byte[] p, byte[] state)
    {
        var result = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            result[i] = state[p[i]];
        }

        return result;
    }

    /// <summary>The inverse written as "byte i of the input goes to output position j where p[j] = i".</summary>
    public static byte[] PermuteInverse(byte[] p, byte[] state)
    {
        var result = new byte[16];
        for (var j = 0; j < 16; j++)
        {
            result[p[j]] = state[j];
        }

        return result;
    }

    /// <summary>Little-endian words rotated with 64-bit arithmetic (no BitOperations, no BinaryPrimitives).</summary>
    public static byte[] Rotate(byte[] amounts, byte[] state, bool left)
    {
        var result = new byte[16];
        for (var w = 0; w < 4; w++)
        {
            ulong value = 0;
            for (var k = 3; k >= 0; k--)
            {
                value = (value << 8) | state[(4 * w) + k];
            }

            var r = left ? amounts[w] : (32 - amounts[w]) % 32;
            var rotated = ((value << r) | (value >> (32 - r))) & 0xFFFFFFFFUL;
            if (r == 0)
            {
                rotated = value;
            }

            for (var k = 0; k < 4; k++)
            {
                result[(4 * w) + k] = (byte)(rotated >> (8 * k));
            }
        }

        return result;
    }

    public static byte[] Mix(byte[] matrix, byte[] state)
    {
        var result = new byte[16];
        for (var c = 0; c < 4; c++)
        {
            for (var r = 0; r < 4; r++)
            {
                var acc = 0;
                for (var k = 0; k < 4; k++)
                {
                    acc ^= Gf(matrix[(4 * r) + k], state[(4 * c) + k]);
                }

                result[(4 * c) + r] = (byte)acc;
            }
        }

        return result;
    }

    /// <summary>Matrix product over GF(2^8).</summary>
    public static byte[] MatMul(byte[] a, byte[] b)
    {
        var result = new byte[16];
        for (var i = 0; i < 4; i++)
        {
            for (var j = 0; j < 4; j++)
            {
                var acc = 0;
                for (var k = 0; k < 4; k++)
                {
                    acc ^= Gf(a[(4 * i) + k], b[(4 * k) + j]);
                }

                result[(4 * i) + j] = (byte)acc;
            }
        }

        return result;
    }

    public static byte[] Xor(byte[] key, byte[] state) => state.Select((b, i) => (byte)(b ^ key[i])).ToArray();

    public static readonly byte[] IdentityMatrix = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];

    /// <summary>The AES S-box taken from FIPS-197 Figure 7 as literal data (not computed).</summary>
    public static readonly byte[] AesSboxLiteral = Convert.FromHexString(
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16");

    /// <summary>Deterministic permutation of 0..n-1 (Fisher-Yates over System.Random with a fixed seed) that is not the identity.</summary>
    public static byte[] RandomPermutation(int n, int seed)
    {
        var random = new Random(seed);
        while (true)
        {
            var p = Enumerable.Range(0, n).Select(i => (byte)i).ToArray();
            for (var i = n - 1; i > 0; i--)
            {
                var j = random.Next(i + 1);
                (p[i], p[j]) = (p[j], p[i]);
            }

            if (!p.SequenceEqual(Enumerable.Range(0, n).Select(i => (byte)i)))
            {
                return p;
            }
        }
    }

    /// <summary>Deterministic random invertible, non-identity matrix (rejection sampling with a determinant test by brute-force row reduction).</summary>
    public static byte[] RandomInvertibleMatrix(int seed)
    {
        var random = new Random(seed);
        var m = new byte[16];
        while (true)
        {
            random.NextBytes(m);
            if (IsInvertible(m) && !m.SequenceEqual(IdentityMatrix))
            {
                return (byte[])m.Clone();
            }
        }
    }

    /// <summary>Invertibility by the rank of the rows, using the oracle arithmetic only.</summary>
    public static bool IsInvertible(byte[] matrix)
    {
        var a = (byte[])matrix.Clone();
        for (var col = 0; col < 4; col++)
        {
            var pivot = Enumerable.Range(col, 4 - col).FirstOrDefault(r => a[(4 * r) + col] != 0, -1);
            if (pivot < 0)
            {
                return false;
            }

            for (var c = 0; c < 4; c++)
            {
                (a[(4 * pivot) + c], a[(4 * col) + c]) = (a[(4 * col) + c], a[(4 * pivot) + c]);
            }

            var inv = GfInverse(a[(4 * col) + col]);
            for (var r = col + 1; r < 4; r++)
            {
                var factor = Gf(a[(4 * r) + col], inv);
                for (var c = 0; c < 4; c++)
                {
                    a[(4 * r) + c] ^= Gf(factor, a[(4 * col) + c]);
                }
            }
        }

        return true;
    }
}
