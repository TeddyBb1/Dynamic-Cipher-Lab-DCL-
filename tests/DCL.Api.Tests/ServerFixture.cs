using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;

namespace DCL.Api.Tests;

/// <summary>The real application on a real Kestrel loopback socket (port 0), as the browser uses it.</summary>
public sealed class ServerFixture : IAsyncLifetime
{
    public WebApplication App { get; private set; } = null!;

    public HttpClient Client { get; private set; } = null!;

    public static async Task<(WebApplication App, HttpClient Client)> StartAsync(int maxConcurrent = 2)
    {
        var app = Program.Build(["--urls", "http://127.0.0.1:0"], b => b.Configuration["Dcl:MaxConcurrentOperations"] = maxConcurrent.ToString(System.Globalization.CultureInfo.InvariantCulture));
        await app.StartAsync();
        var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()), Timeout = TimeSpan.FromMinutes(3) };
        return (app, client);
    }

    public async ValueTask InitializeAsync() => (App, Client) = await StartAsync();

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await App.DisposeAsync();
    }
}

/// <summary>Request helpers that follow docs/web/API_CONTRACT.md.</summary>
internal static class Api
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    public static HttpRequestMessage Request(string path, byte[] body, bool clientHeader = true)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        if (clientHeader)
        {
            request.Headers.Add("X-DCL-Client", "web");
        }

        return request;
    }

    public static byte[] Concat(byte[] key, byte[] data) => [.. key, .. data];

    public static async Task<byte[]> NewKey(HttpClient client)
    {
        using var response = await client.SendAsync(Request("/api/keys", []), TestContext.Current.CancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
    }

    public static async Task<byte[]> Encrypt(HttpClient client, byte[] key, byte[] plaintext, string mode = "aead", string aead = "aes")
    {
        using var response = await client.SendAsync(Request($"/api/encrypt?mode={mode}&aead={aead}", Concat(key, plaintext)), TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
    }

    public static Task<HttpResponseMessage> Decrypt(HttpClient client, byte[] key, byte[] container) =>
        client.SendAsync(Request("/api/decrypt", Concat(key, container)), TestContext.Current.CancellationToken);

    public static async Task<ErrorBody> Error(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<ErrorBody>(Json, TestContext.Current.CancellationToken))!;

    public static string Sha(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "fixtures", name);
}

public sealed record ErrorBody(string Error, string Message, string? Reason);
