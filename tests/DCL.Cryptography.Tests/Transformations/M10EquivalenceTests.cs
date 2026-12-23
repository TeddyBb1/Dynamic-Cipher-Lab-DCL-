using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>M10: every optimized step gives exactly the bytes of its reference definition (deterministic synthetic data).</summary>
public sealed class M10EquivalenceTests
{
    /// <summary>Deterministic stream: SHA-256 of the label and a counter.</summary>
    internal static IEnumerable<byte[]> Blocks(string label, int count)
    {
        for (var i = 0; i < count; i++)
        {
            yield return SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{label}/{i}"))[..16];
        }
    }

    private static IEnumerable<byte[]> EdgeStates()
    {
        yield return new byte[16];
        yield return Enumerable.Repeat((byte)0xFF, 16).ToArray();
        for (var b = 0; b < 128; b++)
        {
            var s = new byte[16];
            s[b >> 3] = (byte)(1 << (b & 7));
            yield return s;
        }
    }

    /// <summary>The MixColumns matrices of 64 V4 profiles (512 matrices) and the AES matrix.</summary>
    internal static IEnumerable<byte[]> Matrices()
    {
        yield return [2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2];
        for (var p = 0; p < 64; p++)
        {
            var profile = CipherProfileGeneratorV4.Generate(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"DCL-M10/matrix-profile/{p}")));
            foreach (var d in profile.Rounds.SelectMany(r => r.Transformations).Where(d => d.Type == TransformationType.MixColumnsGf256))
            {
                yield return d.Parameters.ToArray();
            }
        }
    }

    [Fact]
    public void MixColumns_vector_and_scalar_paths_equal_the_field_arithmetic_on_513_matrices_in_both_directions()
    {
        var states = EdgeStates().Concat(Blocks("DCL-M10/mix-states", 64)).ToArray();
        var count = 0;
        foreach (var m in Matrices())
        {
            var inverse = new byte[16];
            Assert.True(Gf256.TryInvert4x4(m, inverse));
            var t = new MixColumnsGf256Transformation(m);
            foreach (var x in states)
            {
                var expected = x.ToArray();
                MixColumnsGf256Transformation.ApplyReference(expected, m);
                var fast = x.ToArray();
                t.Forward(fast);
                var scalar = x.ToArray();
                t.ForwardScalar(scalar);
                Assert.Equal(expected, fast);
                Assert.Equal(expected, scalar);

                var expectedInverse = x.ToArray();
                MixColumnsGf256Transformation.ApplyReference(expectedInverse, inverse);
                var fastInverse = x.ToArray();
                t.Inverse(fastInverse);
                var scalarInverse = x.ToArray();
                t.InverseScalar(scalarInverse);
                Assert.Equal(expectedInverse, fastInverse);
                Assert.Equal(expectedInverse, scalarInverse);

                t.Inverse(fast);
                Assert.Equal(x, fast);
                count++;
            }
        }

        Assert.Equal(513 * 194, count);
    }

    [Fact]
    public void The_vector_path_is_reported_as_used_or_not_and_both_cases_are_covered_by_the_scalar_test()
    {
        // On x64 and ARM64 the vector path is expected; the scalar path is tested above on every machine either way.
        Assert.Equal(System.Runtime.Intrinsics.Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian, MixColumnsGf256Transformation.VectorPath);
    }
}
