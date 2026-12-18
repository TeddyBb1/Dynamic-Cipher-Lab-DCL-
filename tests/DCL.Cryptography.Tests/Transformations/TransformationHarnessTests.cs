using DCL.Cryptography.Tests.Harness;

namespace DCL.Cryptography.Tests.Transformations;

/// <summary>Runs every configuration through the extended harness: reversibility on edge and 10,000 random states, rejection without mutation, zero allocations, concurrency.</summary>
public sealed class TransformationHarnessTests
{
    public static IEnumerable<object[]> ConfigurationNames() => Configurations.Names();

    [Theory]
    [MemberData(nameof(ConfigurationNames))]
    public void Every_configuration_satisfies_the_full_contract(string name)
    {
        var transformation = Configurations.Create(name);
        try
        {
            var stats = ReversibilityHarness.AssertContract(transformation, seed: 20_240_601 + name.Length, ReversibilityHarness.DefaultRandomSamples);
            Assert.Equal(10_000, stats.RandomStates);
            Assert.Equal(6 + 128, stats.EdgeStates);
        }
        finally
        {
            (transformation as IDisposable)?.Dispose();
        }
    }

    [Fact]
    public void Larger_stress_run_over_every_configuration()
    {
        foreach (var (_, create) in Configurations.All())
        {
            var transformation = create();
            try
            {
                ReversibilityHarness.AssertReversible(transformation, seed: 777, randomSamples: 100_000);
            }
            finally
            {
                (transformation as IDisposable)?.Dispose();
            }
        }
    }
}
