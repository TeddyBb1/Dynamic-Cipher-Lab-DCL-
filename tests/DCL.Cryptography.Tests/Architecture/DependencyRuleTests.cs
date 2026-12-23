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
        var namespaces = new[] { "DCL.Cryptography.Domain", "DCL.Cryptography.Validation", "DCL.Cryptography.Serialization", "DCL.Cryptography.Generation", "DCL.Cryptography.Encryption" };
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
    public void A3_only_the_intended_types_implement_the_transformation_contract()
    {
        var contract = typeof(DCL.Cryptography.Abstractions.IReversibleTransformation);
        var implementations = Library.GetTypes().Where(t => t is { IsInterface: false, IsAbstract: false } && contract.IsAssignableFrom(t)).Select(t => t.Name).Order().ToArray();

        Assert.Equal(
            new[]
            {
                "ExperimentalTransformationPipeline",
                "MixColumnsGf256Transformation",
                "PermuteBytesTransformation",
                "RotateWords32Transformation",
                "SubstituteBytesTransformation",
                "XorRoundKeyTransformation",
            }.Order().ToArray(),
            implementations);
    }

    [Fact]
    public void A4_transformation_implementations_are_public_sealed_and_live_in_the_transformations_namespace()
    {
        var contract = typeof(DCL.Cryptography.Abstractions.IReversibleTransformation);
        foreach (var t in Library.GetTypes().Where(t => !t.IsInterface && contract.IsAssignableFrom(t)))
        {
            Assert.True(t.IsPublic && t.IsSealed, $"{t.Name} must be public and sealed.");
            Assert.Equal("DCL.Cryptography.Transformations", t.Namespace);
        }

        // Support types of the namespace stay internal.
        Assert.False(Library.GetType("DCL.Cryptography.Transformations.TransformationGuard")!.IsPublic);
        Assert.False(Library.GetType("DCL.Cryptography.Mathematics.Gf256")!.IsPublic);
    }

    [Fact]
    public void A5_lower_layers_do_not_depend_on_the_transformations_namespace()
    {
        // Dependency direction: Transformations -> (Domain, Validation, Mathematics, Abstractions); never the reverse.
        const string upper = "DCL.Cryptography.Transformations";
        var lower = new[] { "DCL.Cryptography.Domain", "DCL.Cryptography.Validation", "DCL.Cryptography.Serialization", "DCL.Cryptography.Mathematics", "DCL.Cryptography.Abstractions", "DCL.Cryptography.Generation" };
        const System.Reflection.BindingFlags all = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static
            | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.DeclaredOnly;

        foreach (var type in Library.GetTypes().Where(t => t.Namespace is not null && lower.Contains(t.Namespace)))
        {
            var used = type.GetFields(all).Select(f => f.FieldType)
                .Concat(type.GetProperties(all).Select(p => p.PropertyType))
                .Concat(type.GetMethods(all).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)))
                .Concat(type.GetConstructors(all).SelectMany(c => c.GetParameters().Select(p => p.ParameterType)));
            var locals = type.GetMethods(all).Concat<System.Reflection.MethodBase>(type.GetConstructors(all))
                .SelectMany(m => m.GetMethodBody()?.LocalVariables.Select(l => l.LocalType) ?? []);
            Assert.DoesNotContain(used.Concat(locals).SelectMany(Flatten), u => u.Namespace == upper);
        }
    }

    [Fact]
    public void A8_nothing_outside_the_analysis_namespace_depends_on_it()
    {
        // ADR-028: the research analysis sits above Transformations (it builds the real stages to analyse them, ADR-029) and is never used by encryption, decoding, validation or generation.
        // Like A5 this inspects signatures, fields and locals; a plain call without a typed local is covered by the source review (a grep of src/ finds no other user).
        const string analysis = "DCL.Cryptography.Analysis";
        const System.Reflection.BindingFlags all = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static
            | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.DeclaredOnly;

        foreach (var type in Library.GetTypes().Where(t => t.Namespace != analysis))
        {
            var used = type.GetFields(all).Select(f => f.FieldType)
                .Concat(type.GetProperties(all).Select(p => p.PropertyType))
                .Concat(type.GetMethods(all).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)))
                .Concat(type.GetConstructors(all).SelectMany(c => c.GetParameters().Select(p => p.ParameterType)));
            var locals = type.GetMethods(all).Concat<System.Reflection.MethodBase>(type.GetConstructors(all))
                .SelectMany(m => m.GetMethodBody()?.LocalVariables.Select(l => l.LocalType) ?? []);
            Assert.DoesNotContain(used.Concat(locals).SelectMany(Flatten), u => u.Namespace == analysis);
        }
    }

    private static IEnumerable<Type> Flatten(Type t)
    {
        yield return t;
        foreach (var inner in t.IsGenericType ? t.GetGenericArguments() : t.HasElementType ? [t.GetElementType()!] : Type.EmptyTypes)
        {
            foreach (var x in Flatten(inner))
            {
                yield return x;
            }
        }
    }

    [Fact]
    public void A6_the_transformations_namespace_exposes_only_the_documented_public_types()
    {
        var names = Library.GetExportedTypes().Where(t => t.Namespace == "DCL.Cryptography.Transformations").Select(t => t.Name).Order().ToArray();
        Assert.Equal(
            new[] { "ExperimentalTransformationPipeline", "MixColumnsGf256Transformation", "PermuteBytesTransformation", "RotateWords32Transformation", "SubstituteBytesTransformation", "XorRoundKeyTransformation" }.Order().ToArray(),
            names);
    }

    [Fact]
    public void A7_the_generation_namespace_exposes_only_the_generators_their_exception_and_failure_enum()
    {
        var names = Library.GetExportedTypes().Where(t => t.Namespace == "DCL.Cryptography.Generation").Select(t => t.Name).Order().ToArray();
        Assert.Equal(new[] { "CipherProfileGenerator", "CipherProfileGeneratorV2", "CipherProfileGeneratorV3", "CipherProfileGeneratorV4", "ProfileGenerationException", "ProfileGenerationFailure" }, names);
        Assert.False(Library.GetType("DCL.Cryptography.Generation.IByteSource")!.IsPublic);
        Assert.False(Library.GetType("DCL.Cryptography.Generation.HmacSha256ByteStream")!.IsPublic);
    }

    [Fact]
    public void A9_the_encryption_namespace_exposes_only_the_documented_public_types_and_key_management_none()
    {
        var names = Library.GetExportedTypes().Where(t => t.Namespace == "DCL.Cryptography.Encryption").Select(t => t.Name).Order().ToArray();
        Assert.Equal(
            new[] { "AeadAlgorithm", "DclContainer", "DclMode", "DecryptionFailedException", "DecryptionPolicy", "EncryptionOptions", "ContainerFormatException", "ContainerFormatReason", "ContainerInfo", "ContainerLimits" }.Order().ToArray(),
            names);
        Assert.DoesNotContain(Library.GetExportedTypes(), t => t.Namespace == "DCL.Cryptography.KeyManagement");
        Assert.False(Library.GetType("DCL.Cryptography.KeyManagement.DclKeySchedule")!.IsPublic);
        foreach (var internalName in new[] { "DclCbcEngine", "IInnerLayer", "IdentityInnerLayer", "DclInnerLayer", "AeadCipher", "ContainerCore", "ContainerContext", "ContainerHeader" })
        {
            Assert.False(Library.GetType("DCL.Cryptography.Encryption." + internalName)!.IsPublic, internalName);
        }
    }

    [Fact]
    public void A10_only_the_encryption_namespace_depends_on_key_management_and_nothing_below_depends_on_encryption()
    {
        // Direction: Encryption -> (KeyManagement, Transformations, Generation, Domain); KeyManagement uses the BCL only; no other namespace mentions either.
        var upper = new[] { "DCL.Cryptography.Encryption", "DCL.Cryptography.KeyManagement" };
        const System.Reflection.BindingFlags all = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static
            | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.DeclaredOnly;

        foreach (var type in Library.GetTypes().Where(t => t.Namespace is not null && !upper.Contains(t.Namespace)))
        {
            var used = type.GetFields(all).Select(f => f.FieldType)
                .Concat(type.GetProperties(all).Select(p => p.PropertyType))
                .Concat(type.GetMethods(all).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)))
                .Concat(type.GetConstructors(all).SelectMany(c => c.GetParameters().Select(p => p.ParameterType)));
            var locals = type.GetMethods(all).Concat<System.Reflection.MethodBase>(type.GetConstructors(all))
                .SelectMany(m => m.GetMethodBody()?.LocalVariables.Select(l => l.LocalType) ?? []);
            Assert.DoesNotContain(used.Concat(locals).SelectMany(Flatten), u => upper.Contains(u.Namespace));
        }

        foreach (var type in Library.GetTypes().Where(t => t.Namespace == "DCL.Cryptography.KeyManagement"))
        {
            var used = type.GetMethods(all).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType))
                .Concat(type.GetMethods(all).SelectMany(m => m.GetMethodBody()?.LocalVariables.Select(l => l.LocalType) ?? []));
            Assert.DoesNotContain(used.SelectMany(Flatten), u => u.Namespace is not null && u.Namespace.StartsWith("DCL.Cryptography", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void A8_generation_signatures_fields_and_locals_do_not_mention_serialization_or_transformations()
    {
        var generation = Library.GetTypes().Where(t => t.Namespace == "DCL.Cryptography.Generation").ToList();
        Assert.NotEmpty(generation);
        const System.Reflection.BindingFlags all = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static
            | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.DeclaredOnly;
        foreach (var type in generation)
        {
            var used = type.GetFields(all).Select(f => f.FieldType)
                .Concat(type.GetMethods(all).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)))
                .Concat(type.GetMethods(all).SelectMany(m => m.GetMethodBody()?.LocalVariables.Select(l => l.LocalType) ?? []));
            Assert.DoesNotContain(used.SelectMany(Flatten), u => u.Namespace is "DCL.Cryptography.Transformations" or "DCL.Cryptography.Serialization");
        }
    }
}
