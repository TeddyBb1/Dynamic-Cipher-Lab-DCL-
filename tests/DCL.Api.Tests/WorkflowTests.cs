using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Generation;

namespace DCL.Api.Tests;

/// <summary>Encrypt, decrypt, verify and inspect through the real HTTP API, both modes, both AEADs, real fixture files and boundary sizes.</summary>
public sealed class WorkflowTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static readonly string[] FixtureNames = ["notes-ro.txt", "image.png", "photo.jpg", "document.pdf", "archive.zip"];

    public static TheoryData<string, string, string> Matrix()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var mode in new[] { "aead", "dcl" })
        {
            foreach (var aead in new[] { "aes", "chacha" })
            {
                foreach (var input in new[] { "size:0", "size:1", "size:15", "size:16", "size:17", "size:1048576", "notes-ro.txt", "image.png", "photo.jpg", "document.pdf", "archive.zip" })
                {
                    data.Add(mode, aead, input);
                }
            }
        }

        return data;
    }

    internal static byte[] Input(string name) => name.StartsWith("size:", StringComparison.Ordinal)
        ? System.Security.Cryptography.RandomNumberGenerator.GetBytes(int.Parse(name[5..], System.Globalization.CultureInfo.InvariantCulture))
        : File.ReadAllBytes(Api.Fixture(name));

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task RoundTripRecoversTheOriginalByteForByte(string mode, string aead, string input)
    {
        var ct = TestContext.Current.CancellationToken;
        var original = Input(input);
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, original, mode, aead);
        Assert.Equal(original.Length + ContainerLimits.Overhead + (mode == "dcl" ? 16 - (original.Length % 16) : 0), container.Length);

        using var response = await Api.Decrypt(server.Client, key, container);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/octet-stream", response.Content.Headers.ContentType?.MediaType);
        Assert.StartsWith("kernel;dur=", response.Headers.GetValues("Server-Timing").Single(), StringComparison.Ordinal);
        var recovered = await response.Content.ReadAsByteArrayAsync(ct);
        Assert.Equal(Api.Sha(original), Api.Sha(recovered));
    }

    [Fact]
    public async Task FixturesAreGenuineFilesOfTheirFormat()
    {
        Assert.Equal("%PDF-"u8.ToArray(), File.ReadAllBytes(Api.Fixture("document.pdf"))[..5]);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, File.ReadAllBytes(Api.Fixture("image.png"))[..4]);
        Assert.Equal(new byte[] { 0xFF, 0xD8, 0xFF }, File.ReadAllBytes(Api.Fixture("photo.jpg"))[..3]);
        Assert.Equal("PK"u8.ToArray(), File.ReadAllBytes(Api.Fixture("archive.zip"))[..2]);
        using var zip = System.IO.Compression.ZipFile.OpenRead(Api.Fixture("archive.zip"));
        Assert.Equal(3, zip.Entries.Count);
        Assert.All(FixtureNames, n => Assert.True(new FileInfo(Api.Fixture(n)).Length > 1000));
    }

    [Theory]
    [InlineData("aead")]
    [InlineData("dcl")]
    public async Task TenMiBRoundTrip(string mode)
    {
        var original = Input("size:10485760");
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, original, mode, "aes");
        using var response = await Api.Decrypt(server.Client, key, container);
        Assert.Equal(Api.Sha(original), Api.Sha(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken)));
    }

    [Theory]
    [InlineData("aead", "aes")]
    [InlineData("dcl", "chacha")]
    public async Task MaximumSizeIsAcceptedAndOneMoreByteIsRefused(string mode, string aead)
    {
        var ct = TestContext.Current.CancellationToken;
        var original = Input($"size:{ContainerLimits.MaxPlaintextLength}");
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, original, mode, aead);
        using (var response = await Api.Decrypt(server.Client, key, container))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(Api.Sha(original), Api.Sha(await response.Content.ReadAsByteArrayAsync(ct)));
        }

        using var tooBig = await server.Client.SendAsync(Api.Request($"/api/encrypt?mode={mode}&aead={aead}", Api.Concat(key, [.. original, 0])), ct);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooBig.StatusCode);
        Assert.Equal("too_large", (await Api.Error(tooBig)).Error);
    }

    [Fact]
    public async Task VerifyReportsAuthenticityAndNeverReturnsPlaintext()
    {
        var ct = TestContext.Current.CancellationToken;
        var plaintext = "verify-me: secret text"u8.ToArray();
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, plaintext, "dcl", "aes");

        using var ok = await server.Client.SendAsync(Api.Request("/api/verify", Api.Concat(key, container)), ct);
        var okText = await ok.Content.ReadAsStringAsync(ct);
        Assert.Equal("{\"authentic\":true}", okText);

        var other = await Api.NewKey(server.Client);
        using var bad = await server.Client.SendAsync(Api.Request("/api/verify", Api.Concat(other, container)), ct);
        Assert.Equal(HttpStatusCode.OK, bad.StatusCode);
        Assert.Equal("{\"authentic\":false}", await bad.Content.ReadAsStringAsync(ct));
        Assert.DoesNotContain("secret", okText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InspectShowsUnauthenticatedHeaderAndTheRealProfileFromHeaderBytesOnly()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, new byte[1000], "dcl", "chacha");

        // Only the 96-byte header is sent, with the real total length.
        using var response = await server.Client.SendAsync(Api.Request($"/api/inspect?total={container.Length}", container[..96]), ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = doc.RootElement;
        Assert.False(root.GetProperty("authenticated").GetBoolean());
        Assert.Equal("dcl", root.GetProperty("mode").GetString());
        Assert.Equal("chacha", root.GetProperty("aead").GetString());
        Assert.Equal(4, root.GetProperty("generator_version").GetInt32());
        Assert.Equal(1008, root.GetProperty("payload_length").GetInt32());
        Assert.Equal(992, root.GetProperty("plaintext_min_length").GetInt32());
        Assert.Equal(1007, root.GetProperty("plaintext_max_length").GetInt32());

        var info = DclContainer.ReadHeader(container, container.Length);
        var seed = info.Seed.ToArray();
        Assert.Equal(Convert.ToHexStringLower(seed), root.GetProperty("seed_hex").GetString());
        var expected = ProfileService.Describe(CipherProfileGeneratorV4.Generate(seed));
        Assert.Equal(expected.FingerprintSha256, root.GetProperty("profile").GetProperty("fingerprint_sha256").GetString());
        Assert.Equal(8, root.GetProperty("profile").GetProperty("rounds").GetArrayLength());
        Assert.DoesNotContain(Convert.ToHexStringLower(key), doc.RootElement.GetRawText(), StringComparison.Ordinal);

        var standard = await Api.Encrypt(server.Client, key, new byte[10], "aead", "aes");
        using var r2 = await server.Client.SendAsync(Api.Request("/api/inspect", standard), ct);
        using var d2 = JsonDocument.Parse(await r2.Content.ReadAsStringAsync(ct));
        Assert.False(d2.RootElement.TryGetProperty("profile", out _)); // standard mode: no invented profile
        Assert.Equal(0, d2.RootElement.GetProperty("generator_version").GetInt32());
        Assert.Equal(new string('0', 64), d2.RootElement.GetProperty("seed_hex").GetString());
    }

    [Fact]
    public async Task InfoListsLimitsModesAndPlatformAlgorithms()
    {
        using var doc = JsonDocument.Parse(await server.Client.GetStringAsync("/api/info", TestContext.Current.CancellationToken));
        var r = doc.RootElement;
        Assert.Equal(64 * 1024 * 1024, r.GetProperty("max_plaintext_bytes").GetInt32());
        Assert.Equal(112, r.GetProperty("container_overhead_bytes").GetInt32());
        Assert.Equal(System.Security.Cryptography.AesGcm.IsSupported, r.GetProperty("algorithms")[0].GetProperty("supported").GetBoolean());
        Assert.Equal(System.Security.Cryptography.ChaCha20Poly1305.IsSupported, r.GetProperty("algorithms")[1].GetProperty("supported").GetBoolean());
        Assert.True(r.GetProperty("modes")[0].GetProperty("recommended").GetBoolean());
        Assert.True(r.GetProperty("modes")[1].GetProperty("experimental").GetBoolean());
    }

    [Fact]
    public async Task KeysAreThirtyTwoFreshBytesAndNotCached()
    {
        var ct = TestContext.Current.CancellationToken;
        using var r1 = await server.Client.SendAsync(Api.Request("/api/keys", []), ct);
        Assert.Equal("no-store", r1.Headers.CacheControl?.ToString());
        var a = await r1.Content.ReadAsByteArrayAsync(ct);
        var b = await Api.NewKey(server.Client);
        Assert.Equal(32, a.Length);
        Assert.NotEqual(a, b);
    }

    [Fact]
    public async Task ProfileEndpointsReturnRealV4ParametersWithoutSubkeys()
    {
        var ct = TestContext.Current.CancellationToken;
        var seed = new byte[32];
        seed[0] = 7;
        var json = await server.Client.GetStringAsync($"/api/profile?seed={Convert.ToHexStringLower(seed)}", ct);
        using var doc = JsonDocument.Parse(json);
        var expected = ProfileService.Describe(CipherProfileGeneratorV4.Generate(seed));
        Assert.Equal(expected.FingerprintSha256, doc.RootElement.GetProperty("fingerprint_sha256").GetString());
        var steps = doc.RootElement.GetProperty("rounds").EnumerateArray().SelectMany(r => r.GetProperty("steps").EnumerateArray()).ToList();
        Assert.Equal(CipherProfileGeneratorV4.RoundCount * CipherProfileGeneratorV4.TransformationsPerRound, steps.Count);
        var kinds = steps.Select(s => s.GetProperty("kind").GetString()).ToHashSet();
        Assert.Subset(new HashSet<string?> { "substitute", "permute", "rotate", "mix", "xor_round_key" }, kinds);
        foreach (var s in steps.Where(s => s.GetProperty("kind").GetString() == "xor_round_key"))
        {
            Assert.Equal(2, s.EnumerateObject().Count()); // kind and subkey_index only: no key material
        }

        var sbox = steps.First(s => s.GetProperty("kind").GetString() == "substitute");
        Assert.Equal(256, sbox.GetProperty("table").GetArrayLength());
        Assert.True(sbox.GetProperty("sbox").GetProperty("bijective").GetBoolean());

        using var bad = await server.Client.GetAsync("/api/profile?seed=zz", ct);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var sample = await server.Client.GetFromJsonAsync<JsonElement>("/api/profile/sample", ct);
        Assert.Equal(64, sample.GetProperty("seed_hex").GetString()!.Length);
    }
}
