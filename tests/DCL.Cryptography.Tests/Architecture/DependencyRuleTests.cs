using DCL.Cryptography.Domain;

namespace DCL.Cryptography.Tests.Architecture;

public sealed class DependencyRuleTests
{
    private static readonly System.Reflection.Assembly Library = typeof(CipherProfile).Assembly;

    [Fact]
    public void A1_library_references_only_the_bcl_and_the_di_abstractions()
    {
        foreach (var name in Library.GetReferencedAssemblies())
        {
            var n = name.Name ?? string.Empty;
            var allowed = n.StartsWith("System.", StringComparison.Ordinal)
                || n == "System"
                || n == "netstandard"
                || n == "mscorlib"
                || n == "Microsoft.Extensions.DependencyInjection.Abstractions";
            Assert.True(allowed, $"Unexpected assembly reference: {n}");
        }
    }

    [Fact]
    public void A2_public_types_are_sealed_static_abstract_exception_base_or_enums()
    {
        var namespaces = new[] { "DCL.Cryptography.Domain", "DCL.Cryptography.Validation", "DCL.Cryptography.Serialization" };
        var types = Library.GetExportedTypes().Where(t => t.Namespace is not null && namespaces.Contains(t.Namespace)).ToList();
        Assert.NotEmpty(types);

        foreach (var t in types)
        {
            var ok = t.IsEnum || t.IsSealed; // static classes are abstract + sealed
            Assert.True(ok, $"{t.FullName} must be sealed, static or an enum.");
        }

        // The only public abstract (non-static) type of the library is the exception base.
        var abstractTypes = Library.GetExportedTypes().Where(t => t.IsAbstract && !t.IsSealed && !t.IsInterface).ToList();
        Assert.Equal([typeof(DclCryptographyException)], abstractTypes);
    }

    [Fact]
    public void Library_has_no_public_implementation_of_the_transformation_contract()
    {
        var contract = typeof(DCL.Cryptography.Abstractions.IReversibleTransformation);
        Assert.DoesNotContain(Library.GetTypes(), t => t is { IsInterface: false } && contract.IsAssignableFrom(t));
    }
}
