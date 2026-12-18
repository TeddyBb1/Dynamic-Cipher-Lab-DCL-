using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Tests.Harness;

/// <summary>
/// Reusable check of the <see cref="IReversibleTransformation"/> contract. Milestone M02 runs every transformation through it.
/// A failure throws an xUnit assertion exception whose message names the seed, the sample index and the failing input (test inputs are not secret).
/// </summary>
public static class ReversibilityHarness
{
    /// <summary>Number of random states checked when the caller does not choose.</summary>
    public const int DefaultRandomSamples = 10_000;

    private const int Block = ProfileLimits.BlockSizeBytes;

    /// <summary>Checks determinism, both inverse directions and the length rule on edge states and on seeded random states.</summary>
    /// <param name="t">The transformation under test.</param>
    /// <param name="seed">The seed of the random-state generator; it is reported on failure.</param>
    /// <param name="randomSamples">How many random states to check.</param>
    public static void AssertReversible(IReversibleTransformation t, int seed, int randomSamples = DefaultRandomSamples)
    {
        ArgumentNullException.ThrowIfNull(t);
        ArgumentOutOfRangeException.ThrowIfNegative(randomSamples);

        var index = 0;
        foreach (var state in EdgeStates())
        {
            CheckState(t, state, seed, index++, "edge");
        }

        var random = new Random(seed);
        var buffer = new byte[Block];
        for (var i = 0; i < randomSamples; i++)
        {
            random.NextBytes(buffer);
            CheckState(t, buffer, seed, i, "random");
        }

        CheckLengths(t, seed);
    }

    private static IEnumerable<byte[]> EdgeStates()
    {
        yield return new byte[Block];
        yield return Enumerable.Repeat((byte)0xFF, Block).ToArray();
        yield return Enumerable.Range(0, Block).Select(i => (byte)(i % 2 == 0 ? 0xAA : 0x55)).ToArray();
        yield return Enumerable.Range(0, Block).Select(i => (byte)(i % 2 == 0 ? 0x55 : 0xAA)).ToArray();
        yield return Enumerable.Range(0, Block).Select(i => (byte)i).ToArray();
        yield return Enumerable.Range(0, Block).Select(i => (byte)(Block - 1 - i)).ToArray();
        for (var bit = 0; bit < Block * 8; bit++)
        {
            var state = new byte[Block];
            state[bit / 8] = (byte)(1 << (bit % 8));
            yield return state;
        }
    }

    private static void CheckState(IReversibleTransformation t, byte[] input, int seed, int index, string kind)
    {
        var x = (byte[])input.Clone();

        var forward = (byte[])x.Clone();
        t.Forward(forward);

        var forwardAgain = (byte[])x.Clone();
        t.Forward(forwardAgain);
        if (!forward.AsSpan().SequenceEqual(forwardAgain))
        {
            Fail("Forward is not deterministic", seed, index, kind, x);
        }

        var roundTrip = (byte[])forward.Clone();
        t.Inverse(roundTrip);
        if (!roundTrip.AsSpan().SequenceEqual(x))
        {
            Fail("Inverse(Forward(x)) != x", seed, index, kind, x);
        }

        var inverse = (byte[])x.Clone();
        t.Inverse(inverse);
        var back = (byte[])inverse.Clone();
        t.Forward(back);
        if (!back.AsSpan().SequenceEqual(x))
        {
            Fail("Forward(Inverse(x)) != x", seed, index, kind, x);
        }
    }

    private static void CheckLengths(IReversibleTransformation t, int seed)
    {
        foreach (var length in new[] { 0, Block - 1, Block + 1, 2 * Block })
        {
            AssertRejects(b => t.Forward(b), "Forward", length, seed);
            AssertRejects(b => t.Inverse(b), "Inverse", length, seed);
        }
    }

    private static void AssertRejects(Action<byte[]> call, string name, int length, int seed)
    {
        try
        {
            call(new byte[length]);
        }
        catch (ArgumentException)
        {
            return;
        }

        Xunit.Assert.Fail($"{name} accepted a state of {length} bytes instead of throwing ArgumentException (seed {seed}).");
    }

    private static void Fail(string what, int seed, int index, string kind, byte[] x) =>
        Xunit.Assert.Fail($"{what} (seed {seed}, {kind} sample {index}, input {Convert.ToHexString(x)}).");
}
