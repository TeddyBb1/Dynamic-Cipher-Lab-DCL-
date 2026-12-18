namespace DCL.Cryptography.Abstractions;

/// <summary>
/// A bijection on the 16-byte DCL-128 state, applied in place.
/// <para>
/// Contract for every implementation: it is deterministic; it is total on 16-byte inputs (it never fails for a valid length);
/// it allocates nothing per call; it is immutable and thread-safe after construction;
/// <c>Inverse(Forward(x)) == x</c> and <c>Forward(Inverse(x)) == x</c> hold for every state <c>x</c>.
/// Implementations that hold secret material also implement <see cref="IDisposable"/>; a consumer that holds only this interface type must check for it and dispose. The lifetime and zeroization of any subkey an implementation uses are owned by its creator (the pipeline), not by the transformation.
/// Implementations are not required to run in constant time.
/// </para>
/// </summary>
public interface IReversibleTransformation
{
    /// <summary>Applies the transformation to <paramref name="state"/> in place.</summary>
    /// <param name="state">The state; its length must be <see cref="Domain.ProfileLimits.BlockSizeBytes"/>.</param>
    /// <exception cref="ArgumentException"><paramref name="state"/> does not have exactly 16 bytes.</exception>
    void Forward(Span<byte> state);

    /// <summary>Applies the exact inverse of <see cref="Forward"/> to <paramref name="state"/> in place.</summary>
    /// <param name="state">The state; its length must be <see cref="Domain.ProfileLimits.BlockSizeBytes"/>.</param>
    /// <exception cref="ArgumentException"><paramref name="state"/> does not have exactly 16 bytes.</exception>
    void Inverse(Span<byte> state);
}
