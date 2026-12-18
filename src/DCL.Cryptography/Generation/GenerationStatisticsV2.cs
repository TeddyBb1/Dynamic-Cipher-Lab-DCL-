namespace DCL.Cryptography.Generation;

/// <summary>Observations from one version 2 generation: rejected candidates by kind and stream consumption. Internal research instrumentation.</summary>
internal readonly record struct GenerationStatisticsV2(
    int MatrixARejections,
    int MatrixBRejections,
    int PermutationRejections,
    int RotationRejections,
    int MixingMatrixRejections,
    int BlocksProduced,
    long BytesConsumed);
