using System.Net;
using DCL.Cli;

namespace DCL.Api.Tests;

/// <summary>Local-origin protections, headers, loopback binding, bounded concurrency, cancellation and CLI interoperability.</summary>
public sealed class SecurityTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    [Theory]
    [InlineData("evil.example")]
    [InlineData("192.168.1.10")]
    [InlineData("127.0.0.1.nip.io")]
    public async Task NonLoopbackHostHeadersAreRefused(string host)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/info");
        request.Headers.Host = host;
        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("bad_host", (await Api.Error(response)).Error);
    }

    [Theory]
    [InlineData(null, null, null)]                         // no client header
    [InlineData("web", "http://evil.example", null)]       // foreign origin
    [InlineData("web", "http://127.0.0.1:1", null)]        // another local port
    [InlineData("web", null, "cross-site")]
    [InlineData("web", null, "same-site")]
    [InlineData("other", null, null)]
    public async Task CrossOriginWritesAreRefused(string? client, string? origin, string? fetchSite)
    {
        var request = Api.Request("/api/keys", [], clientHeader: false);
        if (client is not null)
        {
            request.Headers.Add("X-DCL-Client", client);
        }

        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        if (fetchSite is not null)
        {
            request.Headers.Add("Sec-Fetch-Site", fetchSite);
        }

        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("cross_origin", (await Api.Error(response)).Error);
    }

    [Theory]
    [InlineData("/api/profile/sample")]
    [InlineData("/api/info")]
    public async Task CrossSiteGetsAreRefused(string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Sec-Fetch-Site", "cross-site");
        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    /// <summary>S-1: routing ignores case, so /API/keys reaches the same endpoint and must meet the same rules.</summary>
    [Theory]
    [InlineData("POST", "/API/keys")]
    [InlineData("POST", "/Api/Encrypt")]
    [InlineData("GET", "/API/profile/sample")]
    [InlineData("GET", "/aPi/info")]
    public async Task CrossOriginRulesIgnoreThePathCase(string method, string path)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        request.Headers.Add("Origin", "http://evil.example");
        request.Headers.Add("Sec-Fetch-Site", "cross-site");
        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());

        // Without any browser header, a write still needs the client header.
        if (method == "POST")
        {
            using var bare = await server.Client.SendAsync(Api.Request(path, [], clientHeader: false), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Forbidden, bare.StatusCode);
        }
    }

    /// <summary>S-2: Kestrel's own configuration section would replace the checked address.</summary>
    [Theory]
    [InlineData("http://0.0.0.0:5288")]
    [InlineData("http://127.0.0.1:5288")]
    public void KestrelEndpointConfigurationIsRefusedAtStartup(string url)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Program.Build(["--urls", "http://127.0.0.1:0", "--Kestrel:Endpoints:Http:Url=" + url]));
        Assert.Contains("loopback", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SameOriginBrowserWriteIsAccepted()
    {
        var request = Api.Request("/api/keys", []);
        request.Headers.Add("Origin", server.Client.BaseAddress!.GetLeftPart(UriPartial.Authority));
        request.Headers.Add("Sec-Fetch-Site", "same-origin");
        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task PreflightIsNeverAnsweredWithCorsHeaders()
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, "/api/encrypt");
        request.Headers.Add("Origin", "http://evil.example");
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", "x-dcl-client");
        using var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task SecurityHeadersAndNoServerBanner()
    {
        using var response = await server.Client.GetAsync("/api/info", TestContext.Current.CancellationToken);
        Assert.Contains("default-src 'self'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.False(response.Headers.Contains("Server"));
    }

    [Theory]
    [InlineData("http://0.0.0.0:5288")]
    [InlineData("http://*:5288")]
    [InlineData("http://+:5288")]
    [InlineData("http://192.168.0.2:5288")]
    [InlineData("http://127.0.0.1:5288;http://example.com:80")]
    public void NonLoopbackListeningAddressesAreRefusedAtStartup(string urls)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Program.Build(["--urls", urls]));
        Assert.Contains("loopback", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://127.0.0.1:5288")]
    [InlineData("http://localhost:5288")]
    [InlineData("http://[::1]:5288")]
    public void LoopbackAddressesAreAccepted(string url) => LocalOnly.RequireLoopbackUrls([url], allowRemote: false);

    [Fact]
    public async Task ConcurrentRequestsBeyondTheLimitAreRefusedAndTheSlotIsFreedAfterwards()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, client) = await ServerFixture.StartAsync(maxConcurrent: 1);
        await using var appScope = app;
        using var clientScope = client;
        var key = await Api.NewKey(client);
        var gate = (OperationGate)app.Services.GetService(typeof(OperationGate))!;

        var slow = Task.Run(() => Api.Encrypt(client, key, new byte[32 * 1024 * 1024], "dcl", "aes"), ct); // about 1 s in mode 2
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (gate.InUse == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(5, ct);
        }

        using (var busy = await client.SendAsync(Api.Request("/api/encrypt", Api.Concat(key, new byte[10])), ct))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            Assert.Equal("busy", (await Api.Error(busy)).Error);
            Assert.NotNull(busy.Headers.RetryAfter);
        }

        _ = await slow;
        Assert.Equal(0, gate.InUse);
        Assert.Equal(10 + 112, (await Api.Encrypt(client, key, new byte[10])).Length);
    }

    [Fact]
    public async Task ParallelRequestsWithinTheLimitAllSucceedAndAreIndependent()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, client) = await ServerFixture.StartAsync(maxConcurrent: 8);
        await using var appScope = app;
        using var clientScope = client;
        var jobs = Enumerable.Range(0, 8).Select(async i =>
        {
            var key = await Api.NewKey(client);
            var data = System.Security.Cryptography.RandomNumberGenerator.GetBytes(200_000 + i);
            var c = await Api.Encrypt(client, key, data, i % 2 == 0 ? "dcl" : "aead", i % 3 == 0 ? "chacha" : "aes");
            using var r = await Api.Decrypt(client, key, c);
            return Api.Sha(await r.Content.ReadAsByteArrayAsync(ct)) == Api.Sha(data);
        });
        Assert.All(await Task.WhenAll(jobs), Assert.True);
    }

    [Fact]
    public async Task ClientCancellationStopsTheOperationAndFreesTheSlot()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, client) = await ServerFixture.StartAsync(maxConcurrent: 1);
        await using var appScope = app;
        using var clientScope = client;
        var gate = (OperationGate)app.Services.GetService(typeof(OperationGate))!;
        var key = await Api.NewKey(client);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var started = System.Diagnostics.Stopwatch.StartNew();
        var request = client.SendAsync(Api.Request("/api/encrypt?mode=dcl", Api.Concat(key, new byte[64 * 1024 * 1024])), cts.Token);
        while (gate.InUse == 0 && started.Elapsed < TimeSpan.FromSeconds(20))
        {
            await Task.Delay(5, ct);
        }

        await Task.Delay(150, ct);
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        var stopDeadline = DateTime.UtcNow.AddSeconds(10);
        while (gate.InUse != 0 && DateTime.UtcNow < stopDeadline)
        {
            await Task.Delay(5, ct);
        }

        Assert.Equal(0, gate.InUse);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2.5), $"slot freed after {started.Elapsed}; a full 64 MiB mode-2 encryption takes about 2 s or more");
        Assert.Equal(122, (await Api.Encrypt(client, key, new byte[10])).Length);
    }

    [Theory]
    [InlineData("aead", "aes")]
    [InlineData("dcl", "chacha")]
    public async Task CliAndWebContainersAreInterchangeable(string mode, string aead)
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "dcl-m11-" + Guid.NewGuid().ToString("N")));
        try
        {
            string P(string n) => Path.Combine(dir.FullName, n);
            var original = await File.ReadAllBytesAsync(Api.Fixture("document.pdf"), ct);
            await File.WriteAllBytesAsync(P("in.pdf"), original, ct);
            using var o = new StringWriter();
            using var e = new StringWriter();
            Assert.Equal(0, CliApp.Run(["keygen", "--out", P("k.key"), "--allow-unprotected"], o, e));
            Assert.Equal(0, CliApp.Run(["encrypt", "--key", P("k.key"), "--in", P("in.pdf"), "--out", P("cli.dcl"), "--mode", mode == "aead" ? "aead" : "dcl", "--aead", aead], o, e));
            var key = await File.ReadAllBytesAsync(P("k.key"), ct);

            // CLI container -> web decrypt.
            using (var r = await Api.Decrypt(server.Client, key, await File.ReadAllBytesAsync(P("cli.dcl"), ct)))
            {
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                Assert.Equal(Api.Sha(original), Api.Sha(await r.Content.ReadAsByteArrayAsync(ct)));
            }

            // Web container -> CLI decrypt and verify.
            await File.WriteAllBytesAsync(P("web.dcl"), await Api.Encrypt(server.Client, key, original, mode, aead), ct);
            Assert.Equal(0, CliApp.Run(["verify", "--key", P("k.key"), "--in", P("web.dcl")], o, e));
            Assert.Equal(0, CliApp.Run(["decrypt", "--key", P("k.key"), "--in", P("web.dcl"), "--out", P("out.pdf"), "--allow-unprotected"], o, e));
            Assert.Equal(Api.Sha(original), Api.Sha(await File.ReadAllBytesAsync(P("out.pdf"), ct)));

            // Web-generated key file -> CLI.
            var webKey = await Api.NewKey(server.Client);
            await File.WriteAllBytesAsync(P("web.key"), webKey, ct);
            await File.WriteAllBytesAsync(P("web2.dcl"), await Api.Encrypt(server.Client, webKey, original, mode, aead), ct);
            Assert.Equal(0, CliApp.Run(["verify", "--key", P("web.key"), "--in", P("web2.dcl")], o, e));
        }
        finally
        {
            dir.Delete(recursive: true); // only the directory this test created
        }
    }
}
