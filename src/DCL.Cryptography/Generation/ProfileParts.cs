using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Generation;

/// <summary>
/// Parameter draws and round assembly shared by generator versions 1, 2 and 3 (steps B, C, D and E and the round layout; version 3 shares all of it except step D, which it replaces by the Cauchy matrix). The byte-consumption order is part of each
/// version's frozen specification; regression vectors prove that extracting these members changed nothing for version 1.
/// </summary>
internal static class ProfileParts
{
    internal const int MaxCandidateAttempts = 128;

    internal static int DrawPermutation(IByteSource source, Span<byte> destination, int size, string kind)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < size; i++)
            {
                destination[i] = (byte)i;
            }

            BoundedSampler.Shuffle(source, destination[..size]);
            if (ProfileValidator.CheckPermutation(destination[..size], size, kind) is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    internal static int DrawRotation(IByteSource source, Span<byte> destination)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < 4; i++)
            {
                destination[i] = (byte)BoundedSampler.Sample(source, 32);
            }

            if (ProfileValidator.CheckRotations(destination, "r") is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    internal static int DrawMatrix(IByteSource source, Span<byte> destination)
    {
        for (var attempt = 0; attempt < MaxCandidateAttempts; attempt++)
        {
            for (var i = 0; i < 16; i++)
            {
                destination[i] = source.Next();
            }

            if (ProfileValidator.CheckMatrix(destination, "m") is null)
            {
                return attempt;
            }
        }

        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);
    }

    /// <summary>Draws the order of the three remaining transformations (step E) and assembles the five descriptors of one round.</summary>
    internal static RoundDefinition AssembleRound(IByteSource source, ReadOnlySpan<byte> table, ReadOnlySpan<byte> permutation, ReadOnlySpan<byte> rotation, ReadOnlySpan<byte> matrix)
    {
        Span<byte> order = stackalloc byte[3];
        order[0] = (byte)TransformationType.PermuteBytes;
        order[1] = (byte)TransformationType.RotateWords32;
        order[2] = (byte)TransformationType.MixColumnsGf256;
        BoundedSampler.Shuffle(source, order);

        var descriptors = new TransformationDescriptor[5];
        descriptors[0] = new TransformationDescriptor(TransformationType.XorRoundKey, []);
        descriptors[1] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);
        for (var k = 0; k < 3; k++)
        {
            descriptors[2 + k] = (TransformationType)order[k] switch
            {
                TransformationType.PermuteBytes => new TransformationDescriptor(TransformationType.PermuteBytes, permutation),
                TransformationType.RotateWords32 => new TransformationDescriptor(TransformationType.RotateWords32, rotation),
                _ => new TransformationDescriptor(TransformationType.MixColumnsGf256, matrix),
            };
        }

        return new RoundDefinition(descriptors);
    }
}
