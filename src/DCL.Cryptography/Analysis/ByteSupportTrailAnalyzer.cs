using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Analysis;

/// <summary>
/// One round layer of a profile whose stages are byte permutations (<c>PermuteBytes</c>, and <c>RotateWords32</c> by multiples of 8 bits) around the column-wise MDS map: the
/// layer is <c>pb . MIX . pa</c> where <c>pa</c> (applied first) and <c>pb</c> are byte permutations (<c>out[i] = in[p[i]]</c>). Internal research code (M06).
/// </summary>
internal sealed record ByteLayer(byte[] PermutationBefore, byte[] PermutationAfter)
{
    /// <summary>The byte permutation realised by a word rotation whose amounts are multiples of 8 bits; <see langword="null"/> if some amount is not a multiple of 8.</summary>
    internal static byte[]? RotationAsBytePermutation(ReadOnlySpan<byte> rotation)
    {
        var p = new byte[16];
        for (var w = 0; w < 4; w++)
        {
            if (rotation[w] % 8 != 0)
            {
                return null;
            }

            var m = rotation[w] / 8; // bytes moved up by m: byte k of the result is byte (k - m) mod 4 of the input (little-endian rotate left)
            for (var k = 0; k < 4; k++)
            {
                p[(4 * w) + k] = (byte)((4 * w) + ((k - m + 4) % 4));
            }
        }

        return p;
    }

    /// <summary>Composition "apply first, then second": <c>out[i] = in[first[second[i]]]</c>.</summary>
    internal static byte[] Compose(byte[] first, byte[] second)
    {
        var r = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            r[i] = first[second[i]];
        }

        return r;
    }

    /// <summary>Builds the byte layer of a round, or returns <see langword="null"/> if some rotation is not byte-aligned (the byte-level model does not apply).</summary>
    internal static ByteLayer? FromRound(RoundDefinition round)
    {
        ArgumentNullException.ThrowIfNull(round);
        var before = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var after = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var seenMix = false;
        foreach (var d in round.Transformations)
        {
            byte[]? stage = d.Type switch
            {
                TransformationType.PermuteBytes => d.Parameters.ToArray(),
                TransformationType.RotateWords32 => RotationAsBytePermutation(d.Parameters.AsSpan()),
                _ => null,
            };
            if (d.Type == TransformationType.RotateWords32 && stage is null)
            {
                return null;
            }

            if (d.Type == TransformationType.PermuteBytes && d.Parameters.Length != 16)
            {
                return null; // not a valid profile round: the byte model does not apply
            }

            if (d.Type == TransformationType.MixColumnsGf256)
            {
                if (seenMix)
                {
                    return null; // exactly one mixing stage is required by the model
                }

                seenMix = true;
            }
            else if (stage is not null)
            {
                if (seenMix)
                {
                    after = Compose(after, stage);
                }
                else
                {
                    before = Compose(before, stage);
                }
            }
        }

        return seenMix ? new ByteLayer(before, after) : null;
    }
}

/// <summary>Result of a byte-support minimisation: the minimum number of active S-boxes over the rounds, and one chain of active-byte patterns that attains it.</summary>
/// <param name="Minimum">The minimum total number of active S-boxes in the model.</param>
/// <param name="Patterns">Bit masks (bit i = state byte i active) of the S-box layer input of each round of the window, one optimal chain.</param>
internal sealed record ByteTrailResult(int Minimum, ushort[] Patterns);

/// <summary>
/// Lower bounds for the number of active S-boxes over several rounds in the byte-support model (M06, MULTI_ROUND_ANALYSIS.md). The model: the S-box layer is bijective, so the
/// active-byte pattern <c>I_r</c> of the difference before it equals the pattern of the difference after it; the layer is <c>pb . MIX . pa</c> with <c>MIX</c> the column-wise MDS map, and
/// in every non-empty input column of <c>MIX</c> with <c>k</c> active bytes the output column has at least <c>5 - k</c> active bytes (the MDS property). That is a NECESSARY condition on every
/// real difference trail, so the computed minimum is a PROVEN LOWER BOUND for the profile; it ignores the S-box differential distribution table and the actual values of the bytes, so the
/// minimum need not be realised by a real characteristic. Valid only when every stage of the layer is a byte permutation or the MDS map (byte-aligned rotations).
/// </summary>
internal static class ByteSupportTrailAnalyzer
{
    private const int Masks = 1 << 16;

    /// <summary>For each input nibble, the output nibbles allowed by the MDS necessary condition (a zero nibble only gives a zero nibble).</summary>
    private static readonly byte[][] NibbleOptions = BuildNibbleOptions();

    private static byte[][] BuildNibbleOptions()
    {
        var options = new byte[16][];
        options[0] = [0];
        for (var n = 1; n < 16; n++)
        {
            var need = 5 - int.PopCount(n);
            options[n] = Enumerable.Range(1, 15).Where(j => int.PopCount(j) >= need).Select(j => (byte)j).ToArray();
        }

        return options;
    }

    internal static int PermuteMask(int mask, byte[] p)
    {
        var r = 0;
        for (var i = 0; i < 16; i++)
        {
            r |= ((mask >> p[i]) & 1) << i;
        }

        return r;
    }

    /// <summary>
    /// The minimum of <c>sum |I_r|</c> over a window of <paramref name="layers"/>.Length + 1 rounds: round r of the window has input pattern <c>I_r</c> (non-empty for the first round) and
    /// layer <c>layers[r]</c> maps <c>I_r</c> to <c>I_{r+1}</c>. The last round's own layer does not matter and is not passed. Exact within the necessary-condition model.
    /// </summary>
    internal static ByteTrailResult Minimum(IReadOnlyList<ByteLayer> layers)
    {
        ArgumentNullException.ThrowIfNull(layers);
        var f = new int[Masks];
        Array.Fill(f, int.MaxValue);
        for (var m = 1; m < Masks; m++)
        {
            f[m] = int.PopCount(m);
        }

        var parents = new List<ushort[]>();
        foreach (var layer in layers)
        {
            var next = new int[Masks];
            var parent = new ushort[Masks];
            Array.Fill(next, int.MaxValue);
            for (var m = 1; m < Masks; m++)
            {
                if (f[m] == int.MaxValue)
                {
                    continue;
                }

                var y = PermuteMask(m, layer.PermutationBefore);
                var o0 = NibbleOptions[y & 15];
                var o1 = NibbleOptions[(y >> 4) & 15];
                var o2 = NibbleOptions[(y >> 8) & 15];
                var o3 = NibbleOptions[(y >> 12) & 15];
                foreach (var a in o0)
                {
                    foreach (var b in o1)
                    {
                        foreach (var c in o2)
                        {
                            foreach (var d in o3)
                            {
                                var z = PermuteMask(a | (b << 4) | (c << 8) | (d << 12), layer.PermutationAfter);
                                var cost = f[m] + int.PopCount(z);
                                if (cost < next[z])
                                {
                                    next[z] = cost;
                                    parent[z] = (ushort)m;
                                }
                            }
                        }
                    }
                }
            }

            parents.Add(parent);
            f = next;
        }

        var best = 1;
        for (var m = 1; m < Masks; m++)
        {
            if (f[m] < f[best])
            {
                best = m;
            }
        }

        var patterns = new ushort[layers.Count + 1];
        patterns[layers.Count] = (ushort)best;
        for (var r = layers.Count - 1; r >= 0; r--)
        {
            patterns[r] = parents[r][patterns[r + 1]];
        }

        return new ByteTrailResult(f[best], patterns);
    }

    /// <summary>
    /// The two-round lemma bound (valid for any profile): with <c>a_r</c> active S-boxes in round r, <c>a_r + a_{r+1} &gt;= B(L_r)</c> because the S-layer is bijective; disjoint pairs of rounds
    /// add up and an unpaired last round has at least one active S-box. <paramref name="branchNumbers"/> are the (exact or lower-bound) differential branch numbers of the layers of the window.
    /// </summary>
    internal static int LemmaBound(IReadOnlyList<int> branchNumbers, int rounds)
    {
        var total = 0;
        for (var r = 0; r + 1 < rounds; r += 2)
        {
            total += branchNumbers[r];
        }

        return total + (rounds % 2);
    }
}
