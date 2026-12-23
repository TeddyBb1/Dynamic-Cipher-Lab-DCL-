using System.Net;
using DCL.Cryptography.Encryption;

namespace DCL.Api.Tests;

/// <summary>Invalid containers are rejected safely: no plaintext byte in any failed response, and a wrong key looks exactly like a modified container.</summary>
public sealed class RejectionTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static readonly byte[] Secret = "TOP-SECRET-PLAINTEXT-MARKER-0123456789"u8.ToArray();

    public static TheoryData<string, string> Tampering() => new()
    {
        { "aead", "salt" }, { "aead", "nonce" }, { "aead", "ciphertext" }, { "aead", "tag" },
        { "dcl", "salt" }, { "dcl", "nonce" }, { "dcl", "seed" }, { "dcl", "ciphertext" }, { "dcl", "tag" },
    };

    [Theory]
    [MemberData(nameof(Tampering))]
    public async Task ModifiedAuthenticatedBytesFailWithoutOutput(string mode, string field)
    {
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, [.. Secret, .. new byte[100]], mode, "aes");
        var index = field switch
        {
            "salt" => H.SaltOffset + 3,
            "nonce" => H.NonceOffset + 1,
            "seed" => H.SeedOffset + 5,
            "ciphertext" => ContainerLimits.HeaderLength + 2,
            _ => container.Length - 1,
        };
        container[index] ^= 0x01;
        await AssertDecryptionFailed(key, container);

        using var verify = await server.Client.SendAsync(Api.Request("/api/verify", Api.Concat(key, container)), TestContext.Current.CancellationToken);
        Assert.Equal("{\"authentic\":false}", await verify.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("aead")]
    [InlineData("dcl")]
    public async Task WrongKeyGivesTheSameAnswerAsTampering(string mode)
    {
        var ct = TestContext.Current.CancellationToken;
        var key = await Api.NewKey(server.Client);
        var container = await Api.Encrypt(server.Client, key, Secret, mode, "chacha");
        using var wrong = await Api.Decrypt(server.Client, await Api.NewKey(server.Client), container);
        var tampered = (byte[])container.Clone();
        tampered[^1] ^= 0x80;
        using var modified = await Api.Decrypt(server.Client, key, tampered);
        Assert.Equal(wrong.StatusCode, modified.StatusCode);
        Assert.Equal(await wrong.Content.ReadAsStringAsync(ct), await modified.Content.ReadAsStringAsync(ct));
    }

    public static TheoryData<string, string> FormatCases() => new()
    {
        { "magic", "Magic" }, { "version", "Version" }, { "mode", "Mode" }, { "aead", "AeadId" }, { "flags", "Flags" },
        { "keyschedule", "KeyScheduleVersion" }, { "truncated", "TotalLength" }, { "trailing", "TotalLength" }, { "short", "TooShort" }, { "length-field", "TotalLength" }, { "length-high", "PayloadLength" },
    };

    [Theory]
    [MemberData(nameof(FormatCases))]
    public async Task MalformedHeadersAreRejectedBeforeKeyUse(string damage, string reason)
    {
        var key = await Api.NewKey(server.Client);
        var c = await Api.Encrypt(server.Client, key, Secret, "aead", "aes");
        c = damage switch
        {
            "magic" => Set(c, 0, (byte)'X'),
            "version" => Set(c, H.VersionOffset + 1, 2),
            "mode" => Set(c, H.ModeOffset, 9),
            "aead" => Set(c, H.AeadIdOffset, 7),
            "flags" => Set(c, H.FlagsOffset, 1),
            "keyschedule" => Set(c, H.KeyScheduleVersionOffset, 2),
            "truncated" => c[..^1],
            "trailing" => [.. c, 0],
            "short" => c[..50],
            "length-high" => Set(c, H.PayloadLengthOffset + 4, 0x40),
            _ => Set(c, H.PayloadLengthOffset + 7, (byte)(c[H.PayloadLengthOffset + 7] + 1)),
        };

        foreach (var path in new[] { "/api/decrypt", "/api/verify" })
        {
            using var response = await server.Client.SendAsync(Api.Request(path, Api.Concat(key, c)), TestContext.Current.CancellationToken);
            if (damage == "short")
            {
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode); // shorter than key + header: refused before parsing
                continue;
            }

            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
            var error = await Api.Error(response);
            Assert.Equal("format_rejected", error.Error);
            Assert.Equal(reason, error.Reason);
        }

        using var inspect = await server.Client.SendAsync(Api.Request("/api/inspect", c), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, inspect.StatusCode);
        Assert.Equal(reason, (await Api.Error(inspect)).Reason);
    }

    [Fact]
    public async Task ModeByteFlipIsNeverASilentDowngrade()
    {
        var key = await Api.NewKey(server.Client);
        var c = await Api.Encrypt(server.Client, key, Secret, "dcl", "aes");
        c[H.ModeOffset] = 1; // claim standard mode
        using var response = await Api.Decrypt(server.Client, key, c);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        Assert.DoesNotContain("TOP-SECRET", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/api/encrypt", 0)]
    [InlineData("/api/encrypt", 31)]
    [InlineData("/api/decrypt", 32)]
    [InlineData("/api/verify", 100)]
    public async Task ShortBodiesAreRefused(string path, int length)
    {
        using var response = await server.Client.SendAsync(Api.Request(path, new byte[length]), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("too_short", (await Api.Error(response)).Error);
    }

    [Fact]
    public async Task OversizedDeclaredLengthIsRefusedBeforeTheBodyIsRead()
    {
        // A stream that would take minutes to send: the server must answer 413 from the Content-Length alone.
        var ct = TestContext.Current.CancellationToken;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/decrypt") { Content = new StreamContent(new NeverEndingStream()) };
        request.Content.Headers.ContentType = new("application/octet-stream");
        request.Content.Headers.ContentLength = 32L + ContainerLimits.MaxContainerLength + 1;
        request.Headers.Add("X-DCL-Client", "web");
        request.Headers.ExpectContinue = true; // the client sends no body byte until the server has answered
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            using var response = await server.Client.SendAsync(request, cts.Token);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        }
        finally
        {
            Assert.False(cts.IsCancellationRequested);
        }
    }

    [Theory]
    [InlineData("mode=fast")]
    [InlineData("aead=des")]
    [InlineData("mode=AEAD")]
    public async Task UnknownOptionsAreRefusedWithoutFallback(string query)
    {
        using var response = await server.Client.SendAsync(Api.Request("/api/encrypt?" + query, new byte[40]), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("bad_option", (await Api.Error(response)).Error);
    }

    [Fact]
    public async Task WrongContentTypeAndUnknownRoutes()
    {
        var ct = TestContext.Current.CancellationToken;
        var request = Api.Request("/api/encrypt", new byte[40]);
        request.Content!.Headers.ContentType = new("multipart/form-data");
        using var r = await server.Client.SendAsync(request, ct);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, r.StatusCode);
        using var r2 = await server.Client.GetAsync("/api/nothing", ct);
        Assert.Equal(HttpStatusCode.NotFound, r2.StatusCode);
    }

    private async Task AssertDecryptionFailed(byte[] key, byte[] container)
    {
        using var response = await Api.Decrypt(server.Client, key, container);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var body = await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(-1, body.AsSpan().IndexOf(Secret.AsSpan(0, 10)));
        var error = System.Text.Json.JsonSerializer.Deserialize<ErrorBody>(body, Api.Json)!;
        Assert.Equal("decryption_failed", error.Error);
        Assert.Null(error.Reason);
    }

    private static byte[] Set(byte[] c, int index, byte value)
    {
        c[index] = value;
        return c;
    }

    /// <summary>Header offsets from DCL_CONTAINER_SPECIFICATION.md section 3 (the library's own constants are internal).</summary>
    private static class H
    {
        public const int VersionOffset = 4, ModeOffset = 6, AeadIdOffset = 7, KeyScheduleVersionOffset = 8, FlagsOffset = 9;
        public const int SaltOffset = 12, NonceOffset = 44, SeedOffset = 56, PayloadLengthOffset = 88;
    }

    private sealed class NeverEndingStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Thread.Sleep(50);
            return Math.Min(count, 16);
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
