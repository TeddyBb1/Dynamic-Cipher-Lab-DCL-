using System.Security.Cryptography;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;
using DCL.Cryptography.KeyManagement;
using DCL.Cryptography.Transformations;

namespace DCL.Cryptography.Encryption;

/// <summary>
/// The inner layer of the container (ENCRYPTION_ENGINE_SPECIFICATION.md section 6). Internal so that tests can substitute the identity layer or a spy.
/// An implementation receives the master key as a span only for the duration of one call and must not retain it.
/// </summary>
internal interface IInnerLayer
{
    /// <summary>Returns the payload length for a plaintext of the given length.</summary>
    int GetPayloadLength(int plaintextLength);

    /// <summary>Transforms the plaintext into <paramref name="payload"/> and writes the public seed (zeros when there is none).</summary>
    void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken);

    /// <summary>Inverts the (authenticated) payload into <paramref name="plaintext"/> (length of the payload) and returns the plaintext length.</summary>
    int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken);
}

/// <summary>Mode 1 layer: payload equals plaintext, no key, no profile, no padding.</summary>
internal sealed class IdentityInnerLayer : IInnerLayer
{
    public static IdentityInnerLayer Instance { get; } = new();

    public int GetPayloadLength(int plaintextLength) => plaintextLength;

    public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        seed.Clear();
        plaintext.CopyTo(payload);
    }

    public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        payload.CopyTo(plaintext);
        return payload.Length;
    }
}

/// <summary>
/// Mode 2 layer: generates (or regenerates from the authenticated seed) the V4 profile, derives <c>K_T</c>, round keys and IV, and runs CBC with PKCS#7.
/// Key material lives in stack buffers that are zeroed in <c>finally</c>; the pipeline is disposed in <c>finally</c>. Holds no key. The optional
/// <c>trace</c> callback receives the step names (test seam; it never receives key bytes).
/// </summary>
internal sealed class DclInnerLayer : IInnerLayer
{
    private readonly byte[]? _fixedSeed;
    private readonly Action<string>? _trace;
    private readonly Action<string, ReadOnlySpan<byte>>? _observer;
    private readonly Action<string, bool>? _secretObserver;

    public DclInnerLayer(byte[]? fixedSeed = null, Action<string>? trace = null, Action<string, ReadOnlySpan<byte>>? observer = null, Action<string, bool>? secretObserver = null)
    {
        _fixedSeed = fixedSeed;
        _trace = trace;
        _observer = observer;
        _secretObserver = secretObserver;
    }

    public int GetPayloadLength(int plaintextLength) => DclCbcEngine.PaddedLength(plaintextLength);

    public void Encrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> plaintext, Span<byte> seed, Span<byte> payload, CancellationToken cancellationToken)
    {
        _trace?.Invoke("GenerateProfile");
        var profile = _fixedSeed is null ? CipherProfileGeneratorV4.GenerateFresh() : CipherProfileGeneratorV4.Generate(_fixedSeed);
        profile.Seed.AsSpan().CopyTo(seed);

        Span<byte> iv = stackalloc byte[DclKeySchedule.IvLength];
        ExperimentalTransformationPipeline? pipeline = null;
        try
        {
            pipeline = BuildPipeline(masterKey, salt, profile, iv);
            _trace?.Invoke("CbcEncrypt");
            DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, cancellationToken);
        }
        finally
        {
            SecretMemory.Clear(iv, "IV", _secretObserver);
            DisposePipeline(pipeline);
        }
    }

    public int Decrypt(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> payload, Span<byte> plaintext, CancellationToken cancellationToken)
    {
        _trace?.Invoke("GenerateProfile");
        var profile = CipherProfileGeneratorV4.Generate(seed); // validates; the profile is exactly the one the authenticated seed defines

        Span<byte> iv = stackalloc byte[DclKeySchedule.IvLength];
        ExperimentalTransformationPipeline? pipeline = null;
        try
        {
            pipeline = BuildPipeline(masterKey, salt, profile, iv);
            _trace?.Invoke("CbcDecrypt");
            var work = plaintext[..payload.Length];
            DclCbcEngine.DecryptBlocks(pipeline, iv, payload, work, cancellationToken);
            _trace?.Invoke("RemovePadding");
            var length = DclCbcEngine.RemovePadding(work);
            if (length < 0)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                _observer?.Invoke("Layer.PaddingFailure", plaintext);
                throw new CryptographicException("Invalid padding.");
            }

            return length;
        }
        finally
        {
            SecretMemory.Clear(iv, "IV", _secretObserver);
            DisposePipeline(pipeline);
        }
    }

    private void DisposePipeline(ExperimentalTransformationPipeline? pipeline)
    {
        if (pipeline is not null)
        {
            pipeline.Dispose();
            _secretObserver?.Invoke("Pipeline", pipeline.SubkeysCleared);
        }
    }

    private ExperimentalTransformationPipeline BuildPipeline(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, CipherProfile profile, Span<byte> iv)
    {
        var n = 0;
        foreach (var round in profile.Rounds)
        {
            foreach (var descriptor in round.Transformations)
            {
                n += descriptor.Type == TransformationType.XorRoundKey ? 1 : 0;
            }
        }

        if (n is < 1 or > DclKeySchedule.MaxRoundKeys)
        {
            throw new InvalidOperationException("The profile has an invalid number of round keys.");
        }

        Span<byte> transformKey = stackalloc byte[DclKeySchedule.KeyLength];
        Span<byte> roundKeys = stackalloc byte[DclKeySchedule.RoundKeyLength * DclKeySchedule.MaxRoundKeys];
        try
        {
            _trace?.Invoke("DeriveTransformKey");
            DclKeySchedule.DeriveTransformKey(masterKey, salt, transformKey);
            _trace?.Invoke("DeriveRoundKeys");
            DclKeySchedule.DeriveRoundKeys(transformKey, n, roundKeys[..(DclKeySchedule.RoundKeyLength * n)]);
            _trace?.Invoke("DeriveIv");
            DclKeySchedule.DeriveIv(transformKey, n, iv);
            SecretMemory.Clear(transformKey, "K_T.early", _secretObserver);
            return ExperimentalTransformationPipeline.Create(profile, roundKeys[..(DclKeySchedule.RoundKeyLength * n)]);
        }
        finally
        {
            SecretMemory.Clear(transformKey, "K_T", _secretObserver);
            SecretMemory.Clear(roundKeys, "RoundKeys", _secretObserver);
        }
    }
}
