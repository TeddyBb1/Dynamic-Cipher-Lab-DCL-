namespace DCL.Cryptography.Generation;

/// <summary>Observations from one generation: rejected candidates by kind and stream consumption. Internal research instrumentation.</summary>
internal readonly record struct GenerationStatistics(
    int SubstitutionRejections,
    int PermutationRejections,
    int RotationRejections,
    int MatrixRejections,
    int BlocksProduced,
    long BytesConsumed);
