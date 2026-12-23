#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using System.Text.Json;
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// The canonical version 1 vectors (<c>docs/crypto/vectors/dcl_container_v1_vectors.json</c>, produced by the independent Python reference from
/// DCL_CONTAINER_SPECIFICATION.md): C# must write the same bytes, read them back, and reject every invalid case with the reason of the specification.
/// </summary>
public sealed class ContainerVectorTests
{
    private static readonly JsonElement Vectors = Load();

    private static JsonElement Load()
    {
        using var stream = typeof(ContainerVectorTests).Assembly.GetManifestResourceStream("dcl_container_v1_vectors.json")!;
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    private static byte[] Hex(JsonElement e, string name) => Convert.FromHexString(e.GetProperty(name).GetString()!);

    [Fact]
    public void Every_valid_vector_is_reproduced_byte_for_byte_and_decrypts_to_the_plaintext()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        byte[] mk = Hex(Vectors, "mk"), salt = Hex(Vectors, "salt"), nonce = Hex(Vectors, "nonce"), seed = Hex(Vectors, "seed");
        var count = 0;
        foreach (var v in Vectors.GetProperty("valid").EnumerateArray())
        {
            var mode = (DclMode)v.GetProperty("mode").GetInt32();
            var plaintext = Rule(v.GetProperty("plaintext_length").GetInt32());
            var expected = Hex(v, "container");
            var produced = DclContainer.EncryptDeterministic(mk, plaintext, mode, (AeadAlgorithm)v.GetProperty("aead_id").GetInt32(), salt, nonce, mode == DclMode.DclInsideAead ? seed : null);
            Assert.Equal(Convert.ToHexStringLower(expected), Convert.ToHexStringLower(produced));
            Assert.Equal(plaintext, DclContainer.Decrypt(mk, expected));
            Assert.True(DclContainer.VerifyAuthentication(mk, expected));
            count++;
        }

        Assert.Equal(28, count); // 2 modes x 2 algorithms x 7 lengths
    }

    [Fact]
    public void Every_invalid_vector_is_rejected_with_exactly_the_specified_outcome()
    {
        SkipUnlessSupported(AeadAlgorithm.ChaCha20Poly1305);
        var mk = Hex(Vectors, "mk");
        var seen = new HashSet<string>();
        foreach (var v in Vectors.GetProperty("invalid").EnumerateArray())
        {
            var container = Hex(v, "container");
            var expected = v.GetProperty("expected").GetString()!;
            var actual = Outcome(() => DclContainer.Decrypt(mk, container));
            Assert.True(actual == (expected == "DecryptionFailed" ? "failed" : "format:" + expected), $"{v.GetProperty("name")}: expected {expected}, got {actual}");
            seen.Add(expected);
        }

        // Every structural reason of the specification occurs (the Policy* reasons depend on the caller, not on the bytes).
        var structural = Enum.GetNames<ContainerFormatReason>().Where(n => !n.StartsWith("Policy", StringComparison.Ordinal)).Append("DecryptionFailed");
        Assert.Equal(structural.Order(StringComparer.Ordinal), seen.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void ReadHeader_returns_the_public_fields_without_a_key_and_applies_the_same_checks()
    {
        foreach (var v in Vectors.GetProperty("valid").EnumerateArray())
        {
            var container = Hex(v, "container");
            var info = DclContainer.ReadHeader(container.AsSpan(0, 96), container.Length);
            Assert.Equal(v.GetProperty("mode").GetInt32(), (int)info.Mode);
            Assert.Equal(v.GetProperty("aead_id").GetInt32(), (int)info.Algorithm);
            Assert.Equal(info.Mode == DclMode.DclInsideAead ? 4 : 0, info.GeneratorVersion);
            Assert.Equal(v.GetProperty("payload_length").GetInt32(), info.PayloadLength);
            Assert.Equal(Hex(Vectors, "salt"), info.Salt);
            Assert.Equal(Hex(Vectors, "nonce"), info.Nonce);
            Assert.Equal(info.Mode == DclMode.DclInsideAead ? Hex(Vectors, "seed") : new byte[32], info.Seed);
            Assert.Equal(ContainerFormatReason.TotalLength, Assert.Throws<ContainerFormatException>(() => DclContainer.ReadHeader(container, container.Length + 1L)).Reason);
        }

        Assert.Equal(ContainerFormatReason.TooShort, Assert.Throws<ContainerFormatException>(() => DclContainer.ReadHeader(new byte[95], 200)).Reason);
        Assert.Equal(ContainerFormatReason.TooShort, Assert.Throws<ContainerFormatException>(() => DclContainer.ReadHeader([], 0)).Reason);
    }

    [Fact]
    public void When_several_fields_are_wrong_the_first_check_of_the_specified_order_gives_the_reason()
    {
        // (offset, bad value) of each check in the order of the specification, on a mode 1 header; TotalLength is broken through the length argument.
        (ContainerFormatReason Reason, int Offset, byte Value)[] order =
        [
            (ContainerFormatReason.Magic, 3, (byte)'X'), (ContainerFormatReason.Version, 5, 2), (ContainerFormatReason.Mode, 6, 9), (ContainerFormatReason.AeadId, 7, 9),
            (ContainerFormatReason.KeyScheduleVersion, 8, 2), (ContainerFormatReason.Flags, 9, 1), (ContainerFormatReason.GeneratorVersion, 11, 7), (ContainerFormatReason.Seed, 56, 1), (ContainerFormatReason.PayloadLength, 88, 1),
        ];
        for (var first = 0; first < order.Length; first++)
        {
            var header = new byte[96];
            ContainerHeader.Write(header, DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm, 0);
            for (var i = order.Length - 1; i >= first; i--)
            {
                header[order[i].Offset] = order[i].Value;
            }

            Assert.Equal(order[first].Reason, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(header, 5000)).Reason);
            Assert.Equal(ContainerFormatReason.TooShort, Assert.Throws<ContainerFormatException>(() => ContainerHeader.Parse(header, 95)).Reason);
        }
    }

    [Fact]
    public void A_master_key_of_the_wrong_length_is_refused_before_any_step_runs()
    {
        var steps = new List<string>();
        var context = new ContainerContext { Trace = steps.Add };
        foreach (var length in new[] { 0, 16, 31, 33 })
        {
            var ex = Assert.Throws<ArgumentException>(() => ContainerCore.Encrypt(context, new byte[length], Rule(5), Dcl2, null, CancellationToken.None));
            Assert.Contains($"found {length}", ex.Message, StringComparison.Ordinal);
        }

        Assert.Empty(steps);
    }
}
