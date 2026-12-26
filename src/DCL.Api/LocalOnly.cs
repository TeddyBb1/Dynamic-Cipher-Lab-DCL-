using System.Net;

namespace DCL.Api;

/// <summary>
/// Local-first network rules (M11 section 10). The server listens on loopback only unless remote access is explicitly allowed; every request must name a loopback
/// host (DNS-rebinding protection); every state-changing API request must come from the application's own origin and carry the client header, which a cross-origin
/// page cannot send without a CORS preflight that this server never answers.
/// </summary>
internal static class LocalOnly
{
    /// <summary>The header every API POST must carry.</summary>
    public const string ClientHeader = "X-DCL-Client";

    private static readonly string[] LoopbackNames = ["localhost", "127.0.0.1", "[::1]", "::1"];

    /// <summary>Throws if a listening URL is not on a loopback address and remote access was not allowed.</summary>
    public static void RequireLoopbackUrls(IEnumerable<string> urls, bool allowRemote)
    {
        foreach (var url in urls)
        {
            if (!Uri.TryCreate(url.Replace("://*", "://wildcard", StringComparison.Ordinal).Replace("://+", "://wildcard", StringComparison.Ordinal), UriKind.Absolute, out var uri))
            {
                throw new InvalidOperationException($"Invalid listening URL '{url}'.");
            }

            if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            {
                throw new InvalidOperationException($"Unsupported scheme in '{url}'.");
            }

            if (!allowRemote && !IsLoopbackHost(uri.Host))
            {
                throw new InvalidOperationException(
                    $"Refusing to listen on '{url}': DCL web processes plaintext and keys and listens on loopback only. Set Dcl:AllowRemote=true only behind your own access control.");
            }
        }
    }

    /// <summary>
    /// Throws if endpoints are configured in the Kestrel section (appsettings.json, environment or command line): Kestrel would bind those instead of the checked
    /// <c>urls</c> value, on any address (S-2).
    /// </summary>
    public static void RefuseKestrelEndpoints(IConfiguration configuration, bool allowRemote)
    {
        if (!allowRemote && configuration.GetSection("Kestrel:Endpoints").GetChildren().Any())
        {
            throw new InvalidOperationException("Refusing the Kestrel:Endpoints configuration: it replaces the loopback-only address. Use --urls with a loopback address.");
        }
    }

    /// <summary>Whether a host name or literal is loopback.</summary>
    public static bool IsLoopbackHost(string host)
    {
        if (Array.IndexOf(LoopbackNames, host.ToLowerInvariant()) >= 0)
        {
            return true;
        }

        return IPAddress.TryParse(host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip);
    }

    /// <summary>Middleware: Host allow-list, same-origin rule for API writes, security headers.</summary>
    public static async Task Enforce(HttpContext context, RequestDelegate next, bool allowRemote)
    {
        var request = context.Request;
        var response = context.Response;
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers.XFrameOptions = "DENY";
        response.Headers["Cross-Origin-Opener-Policy"] = "same-origin";
        response.Headers["Cross-Origin-Resource-Policy"] = "same-origin";
        response.Headers.ContentSecurityPolicy =
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; " +
            "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

        if (!allowRemote && !IsLoopbackHost(request.Host.Host))
        {
            await Problem.Write(context, StatusCodes.Status400BadRequest, "bad_host", "This server answers only to localhost, 127.0.0.1 or [::1].").ConfigureAwait(false);
            return;
        }

        if (request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)) // routing ignores case, so this rule must too (S-1)
        {
            response.Headers.CacheControl = "no-store";
            var site = request.Headers["Sec-Fetch-Site"].ToString();
            if (site.Length > 0 && site != "same-origin" && site != "none")
            {
                // Review M11-R2: also GETs, so a foreign page cannot make the server compute profiles with no-cors requests.
                await Problem.Write(context, StatusCodes.Status403Forbidden, "cross_origin", "API requests must come from this application.").ConfigureAwait(false);
                return;
            }

            if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method) && !IsSameOriginWrite(request))
            {
                await Problem.Write(context, StatusCodes.Status403Forbidden, "cross_origin", "API requests must come from this application.").ConfigureAwait(false);
                return;
            }
        }

        await next(context).ConfigureAwait(false);
    }

    /// <summary>Same-origin rule for a state-changing API request.</summary>
    internal static bool IsSameOriginWrite(HttpRequest request)
    {
        if (request.Headers[ClientHeader] != "web")
        {
            return false;
        }

        var fetchSite = request.Headers["Sec-Fetch-Site"].ToString();
        if (fetchSite.Length > 0 && fetchSite != "same-origin" && fetchSite != "none")
        {
            return false;
        }

        var origin = request.Headers.Origin.ToString();
        if (origin.Length == 0)
        {
            return true; // non-browser client (CLI tools, tests); browsers always send Origin on cross-origin POST
        }

        return Uri.TryCreate(origin, UriKind.Absolute, out var o)
            && string.Equals(o.Host.Trim('[', ']'), request.Host.Host.Trim('[', ']'), StringComparison.OrdinalIgnoreCase)
            && o.Port == (request.Host.Port ?? (request.IsHttps ? 443 : 80))
            && o.Scheme == request.Scheme;
    }
}
