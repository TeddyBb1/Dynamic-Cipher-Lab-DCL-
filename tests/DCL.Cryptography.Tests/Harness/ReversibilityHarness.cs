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
    /// <returns>Counts of what was actually checked.</returns>
    public static HarnessStats AssertReversible(IReversibleTransformation t, int seed, int randomSamples = DefaultRandomSamples)
    {
        ArgumentNullException.ThrowIfNull(t);
        ArgumentOutOfRangeException.ThrowIfNegative(randomSamples);

        var index = 0;
        foreach (var state in EdgeStates())
        {
            CheckState(t, state, seed, index++, "edge");
        }

        var edgeCount = index;

        var random = new Random(seed);
        var buffer = new byte[Block];
        for (var i = 0; i < randomSamples; i++)
        {
            random.NextBytes(buffer);
            CheckState(t, buffer, seed, i, "random");
        }

        CheckLengths(t, seed);
        return new HarnessStats(edgeCount, randomSamples);
    }

    /// <summary>The full M02 contract check: reversibility, no mutation on rejected input, zero allocations, concurrent use.</summary>
    /// <param name="t">The transformation under test.</param>
    /// <param name="seed">The seed of every random generator used; reported on failure.</param>
    /// <param name="randomSamples">Random states for the reversibility check.</param>
    public static HarnessStats AssertContract(IReversibleTransformation t, int seed, int randomSamples = DefaultRandomSamples)
    {
        var stats = AssertReversible(t, seed, randomSamples);
        AssertNoMutationOnRejectedInput(t, seed);
        AssertNoAllocationInSteadyState(t, seed);
        AssertConcurrentUseMatchesSequential(t, seed);
        return stats;
    }

    /// <summary>Checks that rejected (wrong-length) input is left exactly as the caller supplied it, for both directions.</summary>
    public static void AssertNoMutationOnRejectedInput(IReversibleTransformation t, int seed)
    {
        ArgumentNullException.ThrowIfNull(t);
        var random = new Random(seed);
        foreach (var length in new[] { 0, 1, Block - 1, Block + 1, 2 * Block, 64 })
        {
            var original = new byte[length];
            random.NextBytes(original);
            foreach (var forward in new[] { true, false })
            {
                var copy = (byte[])original.Clone();
                try
                {
                    if (forward)
                    {
                        t.Forward(copy);
                    }
                    else
                    {
                        t.Inverse(copy);
                    }
                }
                catch (ArgumentException)
                {
                }

                if (!copy.AsSpan().SequenceEqual(original))
                {
                    Xunit.Assert.Fail($"{(forward ? "Forward" : "Inverse")} modified a rejected state of {length} bytes (seed {seed}).");
                }
            }
        }
    }

    /// <summary>
    /// Warms the implementation up (JIT, tiering, caches), then checks that valid Forward and Inverse calls allocate zero managed bytes on the
    /// calling thread. Setup, warm-up and exceptional paths are outside the measured region. No timing is involved.
    /// </summary>
    public static void AssertNoAllocationInSteadyState(IReversibleTransformation t, int seed, int warmupIterations = 5_000, int measuredIterations = 5_000)
    {
        ArgumentNullException.ThrowIfNull(t);
        var state = new byte[Block];
        new Random(seed).NextBytes(state);

        for (var i = 0; i < warmupIterations; i++)
        {
            t.Forward(state);
            t.Inverse(state);
        }

        // Up to three windows: a steady-state allocation (any object costs at least 24 bytes) shows in every window, while a one-off allocation of the
        // runtime on this thread (seen once in M09 on Linux: 8,136 bytes in one window of 5,000 iterations, about 1.6 bytes per call) does not repeat.
        long allocated = 0;
        for (var window = 0; window < 3; window++)
        {
            allocated = AllocatedDuring(() => RunMeasured(t, state, measuredIterations));
            if (allocated == 0)
            {
                return;
            }
        }

        Xunit.Assert.Fail($"Valid Forward/Inverse calls allocated managed bytes in 3 of 3 windows of {measuredIterations} iterations, {allocated} in the last (seed {seed}).");
    }

    /// <summary>
    /// Runs the shared instance from several threads, each on its own copies of the same deterministic inputs, and compares every output
    /// with the outputs computed sequentially beforehand. A barrier makes the threads start together. Failures name the seed, thread and index.
    /// </summary>
    public static void AssertConcurrentUseMatchesSequential(IReversibleTransformation t, int seed, int threads = 8, int statesPerThread = 2_000)
    {
        ArgumentNullException.ThrowIfNull(t);
        var random = new Random(seed);
        var inputs = new byte[statesPerThread][];
        var expectedForward = new byte[statesPerThread][];
        var expectedInverse = new byte[statesPerThread][];
        for (var i = 0; i < statesPerThread; i++)
        {
            inputs[i] = new byte[Block];
            random.NextBytes(inputs[i]);
            expectedForward[i] = (byte[])inputs[i].Clone();
            t.Forward(expectedForward[i]);
            expectedInverse[i] = (byte[])inputs[i].Clone();
            t.Inverse(expectedInverse[i]);
        }

        var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var barrier = new Barrier(threads);
        var tasks = new Task[threads];
        for (var thread = 0; thread < threads; thread++)
        {
            var id = thread;
            tasks[thread] = Task.Factory.StartNew(
                () =>
                {
                    var work = new byte[Block];
                    barrier.SignalAndWait();
                    for (var i = 0; i < statesPerThread; i++)
                    {
                        inputs[i].CopyTo(work, 0);
                        t.Forward(work);
                        if (!work.AsSpan().SequenceEqual(expectedForward[i]))
                        {
                            failures.Enqueue($"Forward differs (thread {id}, index {i}, input {Convert.ToHexString(inputs[i])})");
                            return;
                        }

                        inputs[i].CopyTo(work, 0);
                        t.Inverse(work);
                        if (!work.AsSpan().SequenceEqual(expectedInverse[i]))
                        {
                            failures.Enqueue($"Inverse differs (thread {id}, index {i}, input {Convert.ToHexString(inputs[i])})");
                            return;
                        }
                    }
                },
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }

        Task.WaitAll(tasks);
        if (!failures.IsEmpty)
        {
            Xunit.Assert.Fail($"Concurrent use gave a different result than sequential use (seed {seed}): {failures.First()}");
        }
    }

    private static long AllocatedDuring(Action action)
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        action();
        return GC.GetAllocatedBytesForCurrentThread() - before;
    }

    private static void RunMeasured(IReversibleTransformation t, byte[] state, int iterations)
    {
        for (var i = 0; i < iterations; i++)
        {
            t.Forward(state);
            t.Inverse(state);
        }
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

/// <summary>What one harness run actually checked: edge states and random states (each gets two forward calls, a round trip and an inverse-first check).</summary>
/// <param name="EdgeStates">Number of fixed edge states.</param>
/// <param name="RandomStates">Number of seeded random states.</param>
public readonly record struct HarnessStats(int EdgeStates, int RandomStates)
{
    /// <summary>Gets the number of states checked.</summary>
    public int States => EdgeStates + RandomStates;
}
