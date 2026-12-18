using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Transformations;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Generation;

/// <summary>The three reference vectors were computed outside this project by an independent Python implementation of the V1 specification.</summary>
public sealed class GeneratorVectorTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());

    public static IEnumerable<object[]> Vectors()
    {
        yield return
        [
            "A", Convert.ToHexString(new byte[32]),
            "9953a1fb73babada2a65f7985002c5c8c488c440b8b996200a22ed2615fbdc11",
            new[] { "51324", "51342", "51342", "51342", "51234", "51324", "51423", "51432" },
            "5c29abf5d054ac8b90aa92ba7911ab68",
        ];
        yield return
        [
            "B", Convert.ToHexString(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()),
            "07dd7322747acb1cfb6e3c2aa0a821479f30947ccac8aafcb978142f906ef1b1",
            new[] { "51342", "51324", "51423", "51342", "51243", "51243", "51432", "51234" },
            "d89cab8064119c482f151bd64b018a99",
        ];
        yield return
        [
            "C", Convert.ToHexString(Enumerable.Repeat((byte)0xFF, 32).ToArray()),
            "78625e1770d9f1958da8fe2108575cf225f126a2b3e59f1e6e2c575c8dac5453",
            new[] { "51342", "51432", "51324", "51324", "51432", "51324", "51324", "51432" },
            "0088b1dae7dd144c7d76c605593e8e38",
        ];
    }

    private static readonly byte[] Subkeys = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
    private const string InitialState = "000102030405060708090a0b0c0d0e0f";

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Reference_vector(string name, string seedHex, string sha256, string[] order, string finalState)
    {
        Assert.NotEmpty(name);
        var seed = Convert.FromHexString(seedHex);
        var profile = CipherProfileGenerator.Generate(seed);

        Assert.Equal(1, profile.GeneratorVersion);
        Assert.Equal(seed, profile.Seed.ToArray());
        Assert.Equal(8, profile.Rounds.Length);
        Assert.Equal(40, profile.TransformationCount);

        var encoded = Serializer.Serialize(profile);
        Assert.Equal(2505, encoded.Length);
        Assert.Equal(sha256, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(encoded)).ToLowerInvariant());
        Assert.Equal(sha256, Serializer.ComputeFingerprint(profile));

        Assert.Equal(order, profile.Rounds.Select(r => string.Concat(r.Transformations.Select(t => (int)t.Type))).ToArray());

        using var pipeline = ExperimentalTransformationPipeline.Create(profile, Subkeys);
        var state = Convert.FromHexString(InitialState);
        pipeline.Forward(state);
        Assert.Equal(finalState, Convert.ToHexString(state).ToLowerInvariant());
        pipeline.Inverse(state);
        Assert.Equal(InitialState, Convert.ToHexString(state).ToLowerInvariant());

        // The explicit profile decodes without regeneration and is equal.
        Assert.Equal(profile, Serializer.Deserialize(encoded));
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Reverse_execution_with_the_same_subkeys_recovers_every_intermediate_state(string name, string seedHex, string sha, string[] order, string finalState)
    {
        Assert.NotEmpty(name + sha + finalState + order.Length);
        var profile = CipherProfileGenerator.Generate(Convert.FromHexString(seedHex));
        var steps = new List<IReversibleTransformation>();
        var keyIndex = 0;
        foreach (var d in profile.Rounds.SelectMany(r => r.Transformations))
        {
            steps.Add(d.Type switch
            {
                TransformationType.SubstituteBytes => new SubstituteBytesTransformation(d.Parameters.AsSpan()),
                TransformationType.PermuteBytes => new PermuteBytesTransformation(d.Parameters.AsSpan()),
                TransformationType.RotateWords32 => new RotateWords32Transformation(d.Parameters.AsSpan()),
                TransformationType.MixColumnsGf256 => new MixColumnsGf256Transformation(d.Parameters.AsSpan()),
                _ => new XorRoundKeyTransformation(Subkeys.AsSpan(16 * keyIndex++, 16)),
            });
        }

        try
        {
            var states = new List<byte[]> { Convert.FromHexString(InitialState) };
            foreach (var step in steps)
            {
                var next = (byte[])states[^1].Clone();
                step.Forward(next);
                states.Add(next);
            }

            for (var i = steps.Count - 1; i >= 0; i--)
            {
                var back = (byte[])states[i + 1].Clone();
                steps[i].Inverse(back);
                Assert.Equal(states[i], back);
            }

            Assert.Equal(8, keyIndex);
        }
        finally
        {
            foreach (var step in steps)
            {
                (step as IDisposable)?.Dispose();
            }
        }
    }

    [Fact]
    public void The_M01_golden_vectors_are_unchanged()
    {
        Assert.Equal("57a0e51d66826d7dffb9073a99cd473d91f7e5b2e862e00985b0d973f593a832", Serialization.GoldenVectors.Vector1Fingerprint);
        Assert.Equal("161b8d8dfe9809fbb0a1c770eab8c9465ab6a7c535827d3a39a30fab229c674a", Serialization.GoldenVectors.Vector2Fingerprint);
        Assert.Equal(Serialization.GoldenVectors.Vector2Fingerprint, Serializer.ComputeFingerprint(Serializer.Deserialize(Serialization.GoldenVectors.Vector2())));
    }
}
