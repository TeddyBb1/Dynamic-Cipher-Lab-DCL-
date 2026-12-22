namespace DCL.Cryptography.Generation;

/// <summary>Observations from one version 4 generation: rejected candidates by kind and stream consumption. The permutation, the Cauchy matrix and the order are never rejected. Internal research instrumentation.</summary>
internal readonly record struct GenerationStatisticsV4(
    int MatrixARejections,
    int MatrixBRejections,
    int RotationRejections,
    int BlocksProduced,
    long BytesConsumed);
