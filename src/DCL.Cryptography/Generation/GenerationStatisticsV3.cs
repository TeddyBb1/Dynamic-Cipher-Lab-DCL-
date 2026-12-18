namespace DCL.Cryptography.Generation;

/// <summary>Observations from one version 3 generation: rejected candidates by kind and stream consumption. The Cauchy matrix is never rejected. Internal research instrumentation.</summary>
internal readonly record struct GenerationStatisticsV3(
    int MatrixARejections,
    int MatrixBRejections,
    int PermutationRejections,
    int RotationRejections,
    int BlocksProduced,
    long BytesConsumed);
