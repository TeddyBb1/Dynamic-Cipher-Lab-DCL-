using DCL.Cryptography.Abstractions;
using Xunit.Sdk;

namespace DCL.Cryptography.Tests.Harness;

public sealed class ReversibilityHarnessTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void H1_a_correct_transformation_passes(int seed)
    {
        ReversibilityHarness.AssertReversible(new XorConstantDouble(), seed);
    }

    [Fact]
    public void H1_default_sample_count_is_ten_thousand()
    {
        Assert.Equal(10_000, ReversibilityHarness.DefaultRandomSamples);
    }

    [Theory]
    [InlineData(typeof(BrokenInverseDouble), "Inverse(Forward(x)) != x")]
    [InlineData(typeof(NonInjectiveDouble), "Inverse(Forward(x)) != x")]
    [InlineData(typeof(LengthTolerantDouble), "accepted a state of")]
    [InlineData(typeof(NondeterministicDouble), "not deterministic")]
    public void H2_each_defect_class_makes_the_harness_fail_and_reports_the_seed(Type doubleType, string expectedFragment)
    {
        var transformation = (IReversibleTransformation)Activator.CreateInstance(doubleType)!;

        var exception = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertReversible(transformation, seed: 424242));

        Assert.Contains("424242", exception.Message, StringComparison.Ordinal);
        Assert.Contains(expectedFragment, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void H2_failure_message_names_the_sample_and_the_input()
    {
        var exception = Assert.ThrowsAny<XunitException>(() => ReversibilityHarness.AssertReversible(new NonInjectiveDouble(), seed: 5));

        Assert.Contains("sample", exception.Message, StringComparison.Ordinal);
        Assert.Matches("input [0-9A-F]{32}", exception.Message);
    }

    [Fact]
    public void Harness_rejects_null_and_negative_sample_counts()
    {
        Assert.Throws<ArgumentNullException>(() => ReversibilityHarness.AssertReversible(null!, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => ReversibilityHarness.AssertReversible(new XorConstantDouble(), 1, -1));
    }

    private static readonly byte[] Constant = [0x13, 0x37, 0xC0, 0xDE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xFE, 0xED, 0xFA, 0xCE];

    private static void RequireBlock(Span<byte> state)
    {
        if (state.Length != 16)
        {
            throw new ArgumentException("The state must have 16 bytes.", nameof(state));
        }
    }

    /// <summary>Correct: XOR with a constant is self-inverse.</summary>
    private sealed class XorConstantDouble : IReversibleTransformation
    {
        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> state)
        {
            RequireBlock(state);
            for (var i = 0; i < 16; i++)
            {
                state[i] ^= Constant[i];
            }
        }
    }

    /// <summary>Defect: the inverse differs from the forward map in one byte.</summary>
    private sealed class BrokenInverseDouble : IReversibleTransformation
    {
        public void Forward(Span<byte> state)
        {
            RequireBlock(state);
            for (var i = 0; i < 16; i++)
            {
                state[i] ^= Constant[i];
            }
        }

        public void Inverse(Span<byte> state)
        {
            Forward(state);
            state[3] ^= 0x01;
        }
    }

    /// <summary>Defect: Forward clears bit 0 of byte 0, so it is not injective.</summary>
    private sealed class NonInjectiveDouble : IReversibleTransformation
    {
        public void Forward(Span<byte> state)
        {
            RequireBlock(state);
            state[0] &= 0xFE;
        }

        public void Inverse(Span<byte> state) => RequireBlock(state);
    }

    /// <summary>Defect: accepts any length instead of throwing.</summary>
    private sealed class LengthTolerantDouble : IReversibleTransformation
    {
        public void Forward(Span<byte> state) => Apply(state);

        public void Inverse(Span<byte> state) => Apply(state);

        private static void Apply(Span<byte> state)
        {
            for (var i = 0; i < Math.Min(16, state.Length); i++)
            {
                state[i] ^= Constant[i];
            }
        }
    }

    /// <summary>Defect: Forward gives a different result on every call.</summary>
    private sealed class NondeterministicDouble : IReversibleTransformation
    {
        private int _calls;

        public void Forward(Span<byte> state)
        {
            RequireBlock(state);
            state[0] ^= (byte)Interlocked.Increment(ref _calls);
        }

        public void Inverse(Span<byte> state) => RequireBlock(state);
    }
}
