using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;
using Microsoft.Extensions.DependencyInjection;

namespace DCL.Cryptography.Tests.DependencyInjection;

public sealed class RegistrationTests
{
    [Fact]
    public void D1_null_services_are_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => CryptographyServiceCollectionExtensions.AddDclCryptography(null!));
    }

    [Fact]
    public void DI1_both_services_resolve_as_singletons()
    {
        using var provider = new ServiceCollection().AddDclCryptography().BuildServiceProvider(validateScopes: true);

        Assert.Same(provider.GetRequiredService<ProfileValidator>(), provider.GetRequiredService<ProfileValidator>());
        Assert.Same(provider.GetRequiredService<CipherProfileSerializer>(), provider.GetRequiredService<CipherProfileSerializer>());

        using var scope = provider.CreateScope();
        Assert.Same(provider.GetRequiredService<CipherProfileSerializer>(), scope.ServiceProvider.GetRequiredService<CipherProfileSerializer>());
    }

    [Fact]
    public void DI1_registering_twice_keeps_one_registration_per_service()
    {
        var services = new ServiceCollection();

        Assert.Same(services, services.AddDclCryptography());
        services.AddDclCryptography();

        Assert.Single(services, d => d.ServiceType == typeof(ProfileValidator));
        Assert.Single(services, d => d.ServiceType == typeof(CipherProfileSerializer));
        Assert.All(services, d => Assert.Equal(ServiceLifetime.Singleton, d.Lifetime));
    }

    [Fact]
    public void The_resolved_serializer_works_end_to_end()
    {
        using var provider = new ServiceCollection().AddDclCryptography().BuildServiceProvider();
        var serializer = provider.GetRequiredService<CipherProfileSerializer>();

        var bytes = serializer.Serialize(TestProfiles.Golden1());

        Assert.Equal(Serialization.GoldenVectors.Vector1Hex, Convert.ToHexStringLower(bytes));
    }
}
