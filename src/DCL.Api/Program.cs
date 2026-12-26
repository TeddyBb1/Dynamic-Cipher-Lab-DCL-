using DCL.Cryptography.Encryption;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace DCL.Api;

/// <summary>Entry point of the local DCL web application.</summary>
public static class Program
{
    /// <summary>The default address: loopback only.</summary>
    public const string DefaultUrl = "http://127.0.0.1:5288";

    /// <summary>Runs the server until it is stopped.</summary>
    /// <param name="args">Command-line arguments (for example <c>--urls http://127.0.0.1:5300</c>).</param>
    /// <returns>A task that completes when the server stops.</returns>
    public static async Task Main(string[] args)
    {
        await using var app = Build(args);
        await app.RunAsync().ConfigureAwait(false);
    }

    /// <summary>Builds the application (also used by the integration tests with port 0).</summary>
    /// <param name="args">Command-line arguments.</param>
    /// <param name="configure">Optional extra configuration (tests).</param>
    /// <returns>The application, not started.</returns>
    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
        configure?.Invoke(builder);

        var allowRemote = builder.Configuration.GetValue("Dcl:AllowRemote", false);
        var maxConcurrent = Math.Clamp(builder.Configuration.GetValue("Dcl:MaxConcurrentOperations", 2), 1, 8);
        var urls = (builder.Configuration["urls"] ?? DefaultUrl).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        LocalOnly.RequireLoopbackUrls(urls, allowRemote);
        LocalOnly.RefuseKestrelEndpoints(builder.Configuration, allowRemote);
        builder.WebHost.UseUrls(urls);

        builder.WebHost.ConfigureKestrel(k =>
        {
            if (!allowRemote)
            {
                k.Configure(); // detach the default loader, which would also bind endpoints added to the configuration file while the server runs
            }

            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = FileCryptoService.KeyLength + ContainerLimits.MaxContainerLength;
            k.Limits.MinRequestBodyDataRate = new MinDataRate(bytesPerSecond: 64 * 1024, gracePeriod: TimeSpan.FromSeconds(10));
            k.Limits.MinResponseDataRate = new MinDataRate(bytesPerSecond: 64 * 1024, gracePeriod: TimeSpan.FromSeconds(10)); // review M11-R1: a slow reader cannot hold a slot
            k.Limits.MaxConcurrentConnections = 64;
        });

        // No request or body logging: only warnings from the framework, and our handlers log nothing about content.
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(o => o.SingleLine = true);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.Logging.AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Information);

        builder.Services.AddSingleton(new OperationGate(maxConcurrent));

        var app = builder.Build();

        // Unhandled exceptions: a constant body, never a stack trace or exception message.
        app.Use(async (context, next) =>
        {
            try
            {
                await next(context).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                app.Logger.LogError("Unhandled {Type} on {Path}", ex.GetType().Name, context.Request.Path.Value);
                await Problem.Write(context, StatusCodes.Status500InternalServerError, "internal", "Internal error.").ConfigureAwait(false);
            }
        });
        app.Use((context, next) => LocalOnly.Enforce(context, next, allowRemote));
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            OnPrepareResponse = c => c.Context.Response.Headers.CacheControl = c.File.Name == "index.html" ? "no-cache" : "public, max-age=31536000, immutable",
        });
        Endpoints.Map(app);
        return app;
    }
}
