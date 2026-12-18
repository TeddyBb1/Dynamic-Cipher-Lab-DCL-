using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Tests.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>
/// Intermediate states computed independently by an external implementation from GoldenVectors.Vector2.
/// This checks transformation semantics only; it is not an encryption test vector and not a security claim.
/// </summary>
public sealed class ReferenceVectorTests
{
    private const string Input = "000102030405060708090a0b0c0d0e0f";
    private const string Subkey = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    private static readonly string[] Expected =
    [
        "637c777bf26b6fc53001672bfed7ab76", // SubstituteBytes
        "76abd7fe2b670130c56f6bf27b777c63", // PermuteBytes
        "23a77101ced61e7bb95471af70725140", // MixColumnsGf256
        "8091d3b87bced61e5e73a9e201c1c945", // RotateWords32
        "7060214b8f3b20e9a68a5319fd3c37ba", // XorRoundKey
    ];

    private static CipherProfile Profile() => new CipherProfileSerializer(new ProfileValidator()).Deserialize(GoldenVectors.Vector2());

    private static List<TransformationDescriptor> Descriptors() => Profile().Rounds.SelectMany(r => r.Transformations).ToList();

    private static IReversibleTransformation Build(TransformationDescriptor d) => d.Type switch
    {
        TransformationType.SubstituteBytes => new SubstituteBytesTransformation(d.Parameters.AsSpan()),
        TransformationType.PermuteBytes => new PermuteBytesTransformation(d.Parameters.AsSpan()),
        TransformationType.RotateWords32 => new RotateWords32Transformation(d.Parameters.AsSpan()),
        TransformationType.MixColumnsGf256 => new MixColumnsGf256Transformation(d.Parameters.AsSpan()),
        TransformationType.XorRoundKey => new XorRoundKeyTransformation(Convert.FromHexString(Subkey)),
        _ => throw new InvalidOperationException(),
    };

    [Fact]
    public void The_golden_profile_has_the_order_the_reference_assumes()
    {
        Assert.Equal(
            [TransformationType.SubstituteBytes, TransformationType.PermuteBytes, TransformationType.MixColumnsGf256, TransformationType.RotateWords32, TransformationType.XorRoundKey],
            Descriptors().Select(d => d.Type).ToArray());
    }

    [Fact]
    public void Every_intermediate_state_matches_the_external_reference_and_reverse_execution_recovers_each()
    {
        var steps = Descriptors().Select(Build).ToList();
        try
        {
            VerifySteps(steps);
        }
        finally
        {
            foreach (var step in steps)
            {
                (step as IDisposable)?.Dispose();
            }
        }
    }

    private static void VerifySteps(List<IReversibleTransformation> steps)
    {
        var states = new List<byte[]> { Convert.FromHexString(Input) };

        for (var i = 0; i < steps.Count; i++)
        {
            var next = (byte[])states[i].Clone();
            steps[i].Forward(next);
            Assert.Equal(Expected[i], Convert.ToHexString(next).ToLowerInvariant());
            states.Add(next);
        }

        for (var i = steps.Count - 1; i >= 0; i--)
        {
            var back = (byte[])states[i + 1].Clone();
            steps[i].Inverse(back);
            Assert.Equal(states[i], back);
        }

        Assert.Equal(Input, Convert.ToHexString(states[0]).ToLowerInvariant());
    }

    [Fact]
    public void The_pipeline_reproduces_the_final_state_and_recovers_the_input()
    {
        using var pipeline = ExperimentalTransformationPipeline.Create(Profile(), Convert.FromHexString(Subkey));
        var state = Convert.FromHexString(Input);
        pipeline.Forward(state);
        Assert.Equal(Expected[4], Convert.ToHexString(state).ToLowerInvariant());
        pipeline.Inverse(state);
        Assert.Equal(Input, Convert.ToHexString(state).ToLowerInvariant());
    }

    [Fact]
    public void The_reference_agrees_with_the_independent_oracles()
    {
        var d = Descriptors();
        var s = Convert.FromHexString(Input);
        s = Oracles.Substitute(d[0].Parameters.ToArray(), s);
        s = Oracles.Permute(d[1].Parameters.ToArray(), s);
        s = Oracles.Mix(d[2].Parameters.ToArray(), s);
        s = Oracles.Rotate(d[3].Parameters.ToArray(), s, left: true);
        s = Oracles.Xor(Convert.FromHexString(Subkey), s);
        Assert.Equal(Expected[4], Convert.ToHexString(s).ToLowerInvariant());
    }
}
