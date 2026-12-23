using System.Security.Cryptography;
using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// <c>XorRoundKey</c>: <c>s[i] ^= K[i]</c> for the 16-byte subkey <c>K</c>. <c>Forward</c> and <c>Inverse</c> are identical.
/// <para>
/// Ownership: the constructor takes ONE private copy of the subkey; the caller keeps ownership of (and should clear) its own buffer.
/// <see cref="Dispose"/> zeroes the private copy and makes later calls throw <see cref="ObjectDisposedException"/>; whoever creates the
/// instance (the pipeline) disposes it. Dispose must not run concurrently with <c>Forward</c>/<c>Inverse</c>; a call that races with it may return a wrong result. Between calls the instance is
/// immutable and thread-safe. No subkey byte appears in exception messages or <see cref="ToString"/>.
/// </para>
/// <para>
/// Limitation of managed memory: the private copy is a pinned array (since M07), so the garbage collector does not relocate it; the caller's buffer, the
/// JIT (registers, stack slots) and the OS (paging) can still hold subkey bytes that this class cannot erase. Zeroization is best-effort, not a guarantee.
/// </para>
/// </summary>
public sealed class XorRoundKeyTransformation : IReversibleTransformation, IDisposable
{
    [System.Diagnostics.DebuggerBrowsable(System.Diagnostics.DebuggerBrowsableState.Never)]
    private readonly byte[] _subkey;
    private volatile bool _disposed;

    /// <summary>Creates the transformation from a synthetic or derived subkey.</summary>
    /// <param name="subkey">Exactly 16 bytes. Copied once.</param>
    /// <exception cref="ArgumentException"><paramref name="subkey"/> does not have 16 bytes (the message does not contain its content).</exception>
    public XorRoundKeyTransformation(ReadOnlySpan<byte> subkey)
    {
        if (subkey.Length != ProfileLimits.BlockSizeBytes)
        {
            throw new ArgumentException($"The subkey must have exactly 16 bytes; found {subkey.Length}.", nameof(subkey));
        }

        _subkey = GC.AllocateArray<byte>(ProfileLimits.BlockSizeBytes, pinned: true); // pinned (M07 review F4): the GC never moves it, so zeroing on Dispose reaches the only copy
        subkey.CopyTo(_subkey);
    }

    /// <inheritdoc />
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    public void Forward(Span<byte> state) => Apply(state);

    /// <inheritdoc />
    /// <exception cref="ObjectDisposedException">The instance has been disposed.</exception>
    public void Inverse(Span<byte> state) => Apply(state);

    /// <summary>Zeroes the private subkey copy (best effort) and disables the instance. Idempotent.</summary>
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_subkey);
    }

    /// <summary>Gets whether the private subkey copy is all zero (internal check that <see cref="Dispose"/> cleared it; no subkey byte is returned).</summary>
    internal bool IsCleared => !_subkey.AsSpan().ContainsAnyExcept((byte)0);

    /// <summary>Returns the type name only; the subkey is never printed.</summary>
    public override string ToString() => nameof(XorRoundKeyTransformation);

    private void Apply(Span<byte> state)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        TransformationGuard.RequireBlock(state);
        for (var i = 0; i < ProfileLimits.BlockSizeBytes; i++)
        {
            state[i] ^= _subkey[i];
        }
    }
}
