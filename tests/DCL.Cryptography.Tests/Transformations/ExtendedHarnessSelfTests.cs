using DCL.Cryptography.Abstractions;
using DCL.Cryptography.Tests.Harness;
using Xunit.Sdk;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>Intentionally incorrect test doubles prove that the extended harness detects the defects it claims to detect.</summary>
public sealed class ExtendedHarnessSelfTests
{
    [Fact]
    public void A_correct_double_passes_every_extended_check()
    {
        ReversibilityHarness.AssertContract(new Good(), seed: 9, randomSamples: 500);
    }

    [Fact]
    public void Mutation_before_rejection_is_detected()
    {
        var e = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertNoMutationOnRejectedInput(new MutatesBeforeCheck(), seed: 3));
        Assert.Contains("modified a rejected state", e.Message, StringComparison.Ordinal);
        Assert.Contains("seed 3", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Heap_allocation_in_steady_state_is_detected()
    {
        var e = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertNoAllocationInSteadyState(new Allocating(), seed: 4, warmupIterations: 100, measuredIterations: 100));
        Assert.Contains("allocated", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Shared_mutable_state_is_detected_by_the_concurrency_check()
    {
        var e = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertConcurrentUseMatchesSequential(new SharedScratch(), seed: 5, threads: 8, statesPerThread: 20_000));
        Assert.Contains("seed 5", e.Message, StringComparison.Ordinal);
        Assert.Contains("differs", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Stateful_transformation_is_detected_as_not_deterministic()
    {
        var e = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertReversible(new Counter(), seed: 6, randomSamples: 5));
        Assert.Contains("not deterministic", e.Message, StringComparison.Ordinal);
    }

    private static void Require(Span<byte> s)
    {
        if (s.Length != 16)
        {
            throw new ArgumentException("16 bytes required.", nameof(s));
        }
    }

    private sealed class Good : IReversibleTransformation
    {
        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> s)
        {
            Require(s);
            for (var i = 0; i < 16; i++)
            {
                s[i] ^= (byte)(i + 1);
            }
        }
    }

    private sealed class MutatesBeforeCheck : IReversibleTransformation
    {
        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> s)
        {
            if (s.Length > 0)
            {
                s[0] ^= 0xFF;
            }

            Require(s);
            s[0] ^= 0xFF;
        }
    }

    private sealed class Allocating : IReversibleTransformation
    {
        public static byte[]? Sink;

        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> s)
        {
            Require(s);
            Sink = new byte[24];
            s[0] ^= 1;
        }
    }

    /// <summary>Copies the state into a static scratch buffer, so concurrent callers corrupt each other.</summary>
    private sealed class SharedScratch : IReversibleTransformation
    {
        private static readonly byte[] Scratch = new byte[16];

        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> s)
        {
            Require(s);
            s.CopyTo(Scratch);
            for (var i = 0; i < 16; i++)
            {
                Scratch[i] ^= (byte)(i + 1);
            }

            Thread.Yield();
            Scratch.CopyTo(s);
        }
    }

    private sealed class Counter : IReversibleTransformation
    {
        private int _calls;

        public void Forward(Span<byte> state)
        {
            Require(state);
            state[0] ^= (byte)Interlocked.Increment(ref _calls);
        }

        public void Inverse(Span<byte> state)
        {
            Require(state);
            state[0] ^= (byte)Interlocked.Increment(ref _calls);
        }
    }
}
