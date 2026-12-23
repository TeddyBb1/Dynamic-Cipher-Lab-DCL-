namespace DCL.Cryptography.Encryption;

/// <summary>
/// Internal seams of the container (production uses <see cref="Production"/>): an injectable inner layer, a trace of the order of operations,
/// an observer of the scratch buffers (to prove zeroization) and an AEAD availability probe. Never exposed publicly.
/// </summary>
internal sealed class ContainerContext
{
    /// <summary>The context of the public API: DCL inner layer for mode 2, identity for mode 1, no trace.</summary>
    public static ContainerContext Production { get; } = new();

    /// <summary>Gets the inner layer used for every mode, or <see langword="null"/> for the defaults.</summary>
    public IInnerLayer? Layer { get; init; }

    /// <summary>Gets the trace callback (step names only), or <see langword="null"/>.</summary>
    public Action<string>? Trace { get; init; }

    /// <summary>Gets the callback that receives each pooled scratch array holding authenticated payload or plaintext (tests inspect it after the call).</summary>
    public Action<byte[]>? ScratchObserver { get; init; }

    /// <summary>
    /// Gets the callback that receives a named view of a secret-bearing buffer at a failure or release point, <b>before</b> the buffer is returned to the pool
    /// (<c>Auth.Failure</c>, <c>Layer.PaddingFailure</c>, <c>Decrypt.Failure.work</c>, <c>*.Release.*</c>). Tests assert the view is zero there, which
    /// <c>ArrayPool.Return(clearArray: true)</c> would otherwise mask. Never receives key bytes.
    /// </summary>
    public Action<string, ReadOnlySpan<byte>>? BufferObserver { get; init; }

    /// <summary>
    /// Gets the callback told, at every point where a stack buffer or a pipeline copy that held key material was cleared, the name of that buffer and whether it is
    /// all zero (<c>K_A</c>, <c>K_T.early</c>, <c>K_T</c>, <c>RoundKeys</c>, <c>IV</c>, <c>Pipeline</c>). It receives a boolean, never a key byte.
    /// </summary>
    public Action<string, bool>? SecretObserver { get; init; }

    /// <summary>Gets the AEAD availability probe.</summary>
    public Func<AeadAlgorithm, bool> IsSupported { get; init; } = AeadCipher.IsSupported;

    /// <summary>Gets a fixed salt (deterministic vectors only), or <see langword="null"/> for a fresh random one.</summary>
    public byte[]? FixedSalt { get; init; }

    /// <summary>Gets a fixed nonce (deterministic vectors only), or <see langword="null"/> for a fresh random one.</summary>
    public byte[]? FixedNonce { get; init; }

    internal IInnerLayer LayerFor(DclMode mode, byte[]? fixedSeed) =>
        Layer ?? (mode == DclMode.AeadOnly ? IdentityInnerLayer.Instance : new DclInnerLayer(fixedSeed, Trace, BufferObserver, SecretObserver));
}
