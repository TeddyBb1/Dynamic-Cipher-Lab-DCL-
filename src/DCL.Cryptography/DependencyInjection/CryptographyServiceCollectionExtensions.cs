using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;
using Microsoft.Extensions.DependencyInjection.Extensions;

// Microsoft's convention for library authors: the extension is discoverable from the standard namespace.
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registration of the DCL cryptography services.</summary>
public static class CryptographyServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ProfileValidator"/> and <see cref="CipherProfileSerializer"/> as singletons. Both are stateless and thread-safe.
    /// Calling the method more than once is harmless. Nothing is configurable in M01: the limits are part of the profile format.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The same collection, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDclCryptography(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<ProfileValidator>();
        services.TryAddSingleton<CipherProfileSerializer>();
        return services;
    }
}
