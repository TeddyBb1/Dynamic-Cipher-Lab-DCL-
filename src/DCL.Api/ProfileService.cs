using System.Security.Cryptography;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Api;

/// <summary>
/// Public view of a Generator V4 profile: the real parameters the library generates from a public seed, and the library's own S-box and diffusion metrics.
/// A profile and its seed are public data. Round keys are derived from the master key and are never computed or returned here.
/// </summary>
internal static class ProfileService
{
    public static ProfileView FromSeed(ReadOnlySpan<byte> seed) => Describe(CipherProfileGeneratorV4.Generate(seed));

    public static ProfileView Sample() => Describe(CipherProfileGeneratorV4.GenerateFresh());

    public static ProfileView Describe(CipherProfile profile)
    {
        var canonical = new CipherProfileSerializer(new ProfileValidator()).Serialize(profile);
        var rounds = new List<RoundView>(profile.Rounds.Length);
        var subkey = 0;
        for (var r = 0; r < profile.Rounds.Length; r++)
        {
            var steps = new List<StepView>();
            foreach (var t in profile.Rounds[r].Transformations)
            {
                var p = t.Parameters.AsSpan();
                steps.Add(t.Type switch
                {
                    TransformationType.SubstituteBytes => Substitution(p),
                    TransformationType.PermuteBytes => new StepView("permute") { Map = ToInts(p) },
                    TransformationType.RotateWords32 => new StepView("rotate") { Rotations = ToInts(p) },
                    TransformationType.MixColumnsGf256 => Mixing(p),
                    TransformationType.XorRoundKey => new StepView("xor_round_key") { SubkeyIndex = subkey++ },
                    _ => throw new InvalidOperationException("Unknown transformation type."),
                });
            }

            rounds.Add(new RoundView(r + 1, steps));
        }

        return new ProfileView(
            profile.GeneratorVersion,
            Convert.ToHexStringLower(profile.Seed.AsSpan()),
            Convert.ToHexStringLower(SHA256.HashData(canonical)),
            canonical.Length,
            profile.TransformationCount,
            rounds);
    }

    private static StepView Substitution(ReadOnlySpan<byte> table)
    {
        var m = SBoxAnalyzer.Analyze(table);
        var cycles = m.CycleLengths.OrderDescending().ToArray();
        return new StepView("substitute")
        {
            Table = ToInts(table),
            Sbox = new SboxMetricsView(m.Bijective, m.DifferentialUniformity, m.Nonlinearity, m.AlgebraicDegree, m.FixedPoints, cycles.Length, cycles.Length > 0 ? cycles[0] : 0),
        };
    }

    private static StepView Mixing(ReadOnlySpan<byte> matrix) => new("mix")
    {
        Matrix = ToInts(matrix),
        Diffusion = new DiffusionView(
            DiffusionAnalyzer.IsMds(matrix),
            DiffusionAnalyzer.DifferentialBranchNumber(matrix).Value,
            DiffusionAnalyzer.LinearBranchNumber(matrix).Value),
    };

    private static int[] ToInts(ReadOnlySpan<byte> bytes)
    {
        var values = new int[bytes.Length];
        for (var i = 0; i < bytes.Length; i++)
        {
            values[i] = bytes[i];
        }

        return values;
    }
}

/// <summary>A profile.</summary>
internal sealed record ProfileView(int GeneratorVersion, string SeedHex, string FingerprintSha256, int CanonicalBytes, int TransformationCount, IReadOnlyList<RoundView> Rounds);

/// <summary>One round.</summary>
internal sealed record RoundView(int Index, IReadOnlyList<StepView> Steps);

/// <summary>One transformation; only the members of its kind are set.</summary>
internal sealed record StepView(string Kind)
{
    /// <summary>Substitution table <c>s[i] = P[s[i]]</c>.</summary>
    public int[]? Table { get; init; }

    /// <summary>S-box metrics.</summary>
    public SboxMetricsView? Sbox { get; init; }

    /// <summary>Byte permutation <c>out[i] = in[p[i]]</c>.</summary>
    public int[]? Map { get; init; }

    /// <summary>Left rotation in bits of each little-endian 32-bit word.</summary>
    public int[]? Rotations { get; init; }

    /// <summary>4x4 matrix over GF(2^8), row-major.</summary>
    public int[]? Matrix { get; init; }

    /// <summary>Diffusion metrics.</summary>
    public DiffusionView? Diffusion { get; init; }

    /// <summary>Index of the secret subkey (the subkey itself is never exposed).</summary>
    public int? SubkeyIndex { get; init; }
}

/// <summary>S-box metrics computed by the library's analyzer.</summary>
internal sealed record SboxMetricsView(bool Bijective, int DifferentialUniformity, int Nonlinearity, int AlgebraicDegree, int FixedPoints, int Cycles, int LongestCycle);

/// <summary>Diffusion metrics computed by the library's analyzer.</summary>
internal sealed record DiffusionView(bool Mds, int DifferentialBranchNumber, int LinearBranchNumber);
