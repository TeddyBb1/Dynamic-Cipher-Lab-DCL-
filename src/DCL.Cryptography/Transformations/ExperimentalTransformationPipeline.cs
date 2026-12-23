using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Transformations;

/// <summary>
/// EXPERIMENTAL. Composes the transformations of a validated <see cref="CipherProfile"/> into one reversible 16-byte function:
/// <c>Forward</c> applies them in profile order (round by round), <c>Inverse</c> in reverse order, each <c>XorRoundKey</c> with its own subkey.
/// If <c>F = f_n ∘ … ∘ f_1</c> then <c>F^-1 = f_1^-1 ∘ … ∘ f_n^-1</c>. This is a single-block building block for research:
/// no mode of operation, padding, key schedule or authentication, and no security claim. Dispose it to zero its subkey copies.
/// It is thread-safe for concurrent <c>Forward</c>/<c>Inverse</c> calls on separate buffers; <c>Dispose</c> must not race with them, and after any exception the caller must discard its buffer. Both methods throw <see cref="ObjectDisposedException"/> after <c>Dispose</c>.
/// </summary>
public sealed class ExperimentalTransformationPipeline : IReversibleTransformation, IDisposable
{
    private readonly IReversibleTransformation[] _steps;
    private readonly XorRoundKeyTransformation[] _keyed;
    private volatile bool _disposed;

    private ExperimentalTransformationPipeline(IReversibleTransformation[] steps, XorRoundKeyTransformation[] keyed)
    {
        _steps = steps;
        _keyed = keyed;
    }

    /// <summary>Gets the number of composed transformations.</summary>
    public int StepCount => _steps.Length;

    /// <summary>Gets the number of subkeys (<c>XorRoundKey</c> descriptors) the profile requires.</summary>
    public int SubkeyCount => _keyed.Length;

    /// <summary>Builds the pipeline for <paramref name="profile"/> using externally supplied subkeys.</summary>
    /// <param name="profile">A profile; it is validated first.</param>
    /// <param name="subkeys">The 16-byte subkeys <c>K[0..n-1]</c> concatenated, in profile order of the <c>XorRoundKey</c> descriptors; the caller keeps ownership.</param>
    /// <returns>The pipeline.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="profile"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidProfileException">The profile is invalid.</exception>
    /// <exception cref="ArgumentException"><paramref name="subkeys"/> does not hold exactly 16 bytes per <c>XorRoundKey</c> descriptor.</exception>
    public static ExperimentalTransformationPipeline Create(CipherProfile profile, ReadOnlySpan<byte> subkeys)
    {
        ArgumentNullException.ThrowIfNull(profile);
        new ProfileValidator().Validate(profile).ThrowIfInvalid();

        var keyCount = 0;
        foreach (var round in profile.Rounds)
        {
            foreach (var descriptor in round.Transformations)
            {
                keyCount += descriptor.Type == TransformationType.XorRoundKey ? 1 : 0;
            }
        }

        if (subkeys.Length != keyCount * ProfileLimits.BlockSizeBytes)
        {
            throw new ArgumentException($"The profile needs {keyCount} subkey(s) of 16 bytes; found {subkeys.Length} bytes.", nameof(subkeys));
        }

        var steps = new List<IReversibleTransformation>(profile.TransformationCount);
        var keyed = new List<XorRoundKeyTransformation>(keyCount);
        try
        {
            foreach (var round in profile.Rounds)
            {
                foreach (var descriptor in round.Transformations)
                {
                    var parameters = descriptor.Parameters.AsSpan();
                    IReversibleTransformation step;
                    switch (descriptor.Type)
                    {
                        case TransformationType.SubstituteBytes:
                            step = new SubstituteBytesTransformation(parameters);
                            break;
                        case TransformationType.PermuteBytes:
                            step = new PermuteBytesTransformation(parameters);
                            break;
                        case TransformationType.RotateWords32:
                            step = new RotateWords32Transformation(parameters);
                            break;
                        case TransformationType.MixColumnsGf256:
                            step = new MixColumnsGf256Transformation(parameters);
                            break;
                        case TransformationType.XorRoundKey:
                            var xor = new XorRoundKeyTransformation(subkeys.Slice(keyed.Count * ProfileLimits.BlockSizeBytes, ProfileLimits.BlockSizeBytes));
                            keyed.Add(xor);
                            step = xor;
                            break;
                        default:
                            throw new ArgumentException($"Unsupported transformation type {descriptor.Type}.", nameof(profile));
                    }

                    steps.Add(step);
                }
            }

            return new ExperimentalTransformationPipeline(steps.ToArray(), keyed.ToArray());
        }
        catch
        {
            foreach (var k in keyed)
            {
                k.Dispose();
            }

            throw;
        }
    }

    /// <inheritdoc />
    public void Forward(Span<byte> state)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        TransformationGuard.RequireBlock(state);
        foreach (var step in _steps)
        {
            step.Forward(state);
        }
    }

    /// <inheritdoc />
    public void Inverse(Span<byte> state)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        TransformationGuard.RequireBlock(state);
        for (var i = _steps.Length - 1; i >= 0; i--)
        {
            _steps[i].Inverse(state);
        }
    }

    /// <summary>Zeroes every subkey copy (best effort) and disables the pipeline. Not safe to call during <c>Forward</c>/<c>Inverse</c>.</summary>
    public void Dispose()
    {
        _disposed = true;
        foreach (var k in _keyed)
        {
            k.Dispose();
        }
    }

    /// <summary>Gets whether every subkey copy is all zero (internal check after <see cref="Dispose"/>; no subkey byte is returned).</summary>
    internal bool SubkeysCleared => Array.TrueForAll(_keyed, k => k.IsCleared);

    /// <summary>Returns the step counts only.</summary>
    public override string ToString() => $"ExperimentalTransformationPipeline({StepCount} steps)";
}
