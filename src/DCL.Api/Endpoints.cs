using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using DCL.Cryptography.Encryption;

namespace DCL.Api;

/// <summary>
/// HTTP endpoints (docs/web/API_CONTRACT.md). Binary requests are <c>application/octet-stream</c> bodies with a declared Content-Length: <c>key (32 bytes) || data</c> for
/// encrypt, decrypt and verify, so no key appears in a URL, header, form field or log, and no multipart temporary file is ever written.
/// </summary>
internal static class Endpoints
{
    private const string Octet = "application/octet-stream";

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api");
        api.MapGet("/info", Info);
        api.MapPost("/keys", NewKey);
        api.MapPost("/encrypt", Encrypt);
        api.MapPost("/decrypt", Decrypt);
        api.MapPost("/verify", Verify);
        api.MapPost("/inspect", Inspect);
        api.MapGet("/profile/sample", (HttpContext c) => Results.Json(ProfileService.Sample(), Problem.Json));
        api.MapGet("/profile", ProfileFromSeed);
        api.Map("/{**rest}", (HttpContext c) => Problem.Write(c, StatusCodes.Status404NotFound, "not_found", "Unknown API route."));
    }

    private static IResult Info(OperationGate gate) => Results.Json(
        new
        {
            Application = "Dynamic Cipher Lab web",
            Version = typeof(Endpoints).Assembly.GetName().Version?.ToString(3),
            ContainerFormatVersion = ContainerLimits.FormatVersion,
            KeyScheduleVersion = ContainerLimits.KeyScheduleVersion,
            GeneratorVersion = ContainerLimits.GeneratorVersion,
            KeyLength = ContainerLimits.MasterKeyLength,
            MaxPlaintextBytes = ContainerLimits.MaxPlaintextLength,
            MaxContainerBytes = ContainerLimits.MaxContainerLength,
            ContainerOverheadBytes = ContainerLimits.Overhead,
            MaxConcurrentOperations = gate.MaxConcurrent,
            Modes = new[]
            {
                new { Id = "aead", Code = 1, Name = "Standard AEAD", Recommended = true, Experimental = false },
                new { Id = "dcl", Code = 2, Name = "DCL-128 inside AEAD", Recommended = false, Experimental = true },
            },
            Algorithms = new[]
            {
                new { Id = "aes", Code = 1, Name = "AES-256-GCM", Supported = FileCryptoService.IsSupported(AeadAlgorithm.Aes256Gcm) },
                new { Id = "chacha", Code = 2, Name = "ChaCha20-Poly1305", Supported = FileCryptoService.IsSupported(AeadAlgorithm.ChaCha20Poly1305) },
            },
            Processing = "in memory on this computer's local server; nothing is stored",
        },
        Problem.Json);

    private static async Task NewKey(HttpContext context)
    {
        var key = FileCryptoService.GenerateKey();
        try
        {
            await WriteBinary(context, key, "dcl.key", null).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static Task Encrypt(HttpContext context, OperationGate gate)
    {
        var query = context.Request.Query;
        var mode = query["mode"].ToString() switch
        {
            "" or "aead" => DclMode.AeadOnly,
            "dcl" => DclMode.DclInsideAead,
            _ => (DclMode?)null,
        };
        var algorithm = query["aead"].ToString() switch
        {
            "" or "aes" => AeadAlgorithm.Aes256Gcm,
            "chacha" => AeadAlgorithm.ChaCha20Poly1305,
            _ => (AeadAlgorithm?)null,
        };
        if (mode is null || algorithm is null)
        {
            return Problem.Write(context, StatusCodes.Status400BadRequest, "bad_option", "mode must be aead or dcl; aead must be aes or chacha.");
        }

        var options = new EncryptionOptions(mode.Value, algorithm.Value);
        return Run(context, gate, FileCryptoService.KeyLength, FileCryptoService.KeyLength + ContainerLimits.MaxPlaintextLength, async (body, ct) =>
        {
            var started = Stopwatch.GetTimestamp();
            var container = FileCryptoService.Encrypt(body.AsSpan(0, FileCryptoService.KeyLength), body.AsSpan(FileCryptoService.KeyLength), options, ct);
            await WriteBinary(context, container, "container.dcl", Stopwatch.GetElapsedTime(started)).ConfigureAwait(false);
        });
    }

    private static Task Decrypt(HttpContext context, OperationGate gate) =>
        Run(context, gate, FileCryptoService.KeyLength + ContainerLimits.HeaderLength, FileCryptoService.KeyLength + ContainerLimits.MaxContainerLength, async (body, ct) =>
        {
            var started = Stopwatch.GetTimestamp();
            byte[]? plaintext = null;
            try
            {
                // DclContainer.Decrypt returns only after the AEAD tag of the whole container verified; nothing is sent before that.
                plaintext = FileCryptoService.Decrypt(body.AsSpan(0, FileCryptoService.KeyLength), body.AsSpan(FileCryptoService.KeyLength), ct);
                await WriteBinary(context, plaintext, "recovered.bin", Stopwatch.GetElapsedTime(started)).ConfigureAwait(false);
            }
            finally
            {
                if (plaintext is not null)
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }
        });

    private static Task Verify(HttpContext context, OperationGate gate) =>
        Run(context, gate, FileCryptoService.KeyLength + ContainerLimits.HeaderLength, FileCryptoService.KeyLength + ContainerLimits.MaxContainerLength, async (body, ct) =>
        {
            var started = Stopwatch.GetTimestamp();
            var authentic = FileCryptoService.Verify(body.AsSpan(0, FileCryptoService.KeyLength), body.AsSpan(FileCryptoService.KeyLength));
            SetTiming(context, Stopwatch.GetElapsedTime(started));
            await context.Response.WriteAsJsonAsync(new VerifyResult(authentic), Problem.Json, ct).ConfigureAwait(false);
        });

    /// <summary>Body: the container, or only its first bytes (at least the 96-byte header) with <c>?total=</c> the real container length. No key.</summary>
    private static Task Inspect(HttpContext context, OperationGate gate)
    {
        long? total = null;
        if (context.Request.Query.TryGetValue("total", out var t))
        {
            if (!long.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var v))
            {
                return Problem.Write(context, StatusCodes.Status400BadRequest, "bad_option", "total must be a non-negative integer.");
            }

            total = v;
        }

        return Run(context, gate, 0, ContainerLimits.MaxContainerLength, async (body, ct) =>
        {
            var info = FileCryptoService.Inspect(body, total ?? body.Length);
            var length = total ?? body.Length;
            var view = new InspectView(
                Authenticated: false,
                FormatVersion: ContainerLimits.FormatVersion,
                Mode: info.Mode == DclMode.AeadOnly ? "aead" : "dcl",
                ModeCode: (int)info.Mode,
                Aead: info.Algorithm == AeadAlgorithm.Aes256Gcm ? "aes" : "chacha",
                AeadCode: (int)info.Algorithm,
                AeadName: info.Algorithm == AeadAlgorithm.Aes256Gcm ? "AES-256-GCM" : "ChaCha20-Poly1305",
                AeadSupported: FileCryptoService.IsSupported(info.Algorithm),
                KeyScheduleVersion: ContainerLimits.KeyScheduleVersion,
                GeneratorVersion: info.GeneratorVersion,
                PayloadLength: info.PayloadLength,
                ContainerLength: length,
                PlaintextMinLength: info.Mode == DclMode.AeadOnly ? info.PayloadLength : info.PayloadLength - 16, // mode 2: PKCS#7 adds 1 to 16 bytes
                PlaintextMaxLength: info.Mode == DclMode.AeadOnly ? info.PayloadLength : info.PayloadLength - 1,
                SaltHex: Convert.ToHexStringLower(info.Salt.AsSpan()),
                NonceHex: Convert.ToHexStringLower(info.Nonce.AsSpan()),
                SeedHex: Convert.ToHexStringLower(info.Seed.AsSpan()),
                Profile: info.Mode == DclMode.DclInsideAead ? ProfileService.FromSeed(info.Seed.AsSpan()) : null);
            await context.Response.WriteAsJsonAsync(view, Problem.Json, ct).ConfigureAwait(false);
        });
    }

    private static Task ProfileFromSeed(HttpContext context)
    {
        var hex = context.Request.Query["seed"].ToString();
        if (hex.Length != 64 || !hex.All(Uri.IsHexDigit))
        {
            return Problem.Write(context, StatusCodes.Status400BadRequest, "bad_option", "seed must be 64 hexadecimal characters (32 bytes).");
        }

        return context.Response.WriteAsJsonAsync(ProfileService.FromSeed(Convert.FromHexString(hex)), Problem.Json, context.RequestAborted);
    }

    /// <summary>Shared request pipeline: content type, declared and bounded length, a gate slot before allocation, cancellation, error mapping, zeroing of the body.</summary>
    private static async Task Run(HttpContext context, OperationGate gate, int minLength, int maxLength, Func<byte[], CancellationToken, Task> operation)
    {
        var request = context.Request;
        if (!string.Equals(request.ContentType, Octet, StringComparison.OrdinalIgnoreCase))
        {
            await Problem.Write(context, StatusCodes.Status415UnsupportedMediaType, "bad_content_type", "Send the data as application/octet-stream.").ConfigureAwait(false);
            return;
        }

        if (request.ContentLength is not { } declared)
        {
            await Problem.Write(context, StatusCodes.Status411LengthRequired, "length_required", "Content-Length is required.").ConfigureAwait(false);
            return;
        }

        if (declared > maxLength)
        {
            await Problem.Write(context, StatusCodes.Status413PayloadTooLarge, "too_large", "The input exceeds the 64 MiB limit of the .dcl format.").ConfigureAwait(false);
            return;
        }

        if (declared < minLength)
        {
            var message = minLength > FileCryptoService.KeyLength ? "The request needs a 32-byte key and a complete container." : "The request needs a 32-byte key.";
            await Problem.Write(context, StatusCodes.Status400BadRequest, "too_short", message).ConfigureAwait(false);
            return;
        }

        if (!gate.TryEnter())
        {
            context.Response.Headers.RetryAfter = "2";
            await Problem.Write(context, StatusCodes.Status503ServiceUnavailable, "busy", "The server is processing other files. Try again in a moment.").ConfigureAwait(false);
            return;
        }

        byte[]? body = null;
        var ct = context.RequestAborted;
        try
        {
            body = await BoundedBody.ReadAsync(request, (int)declared, ct).ConfigureAwait(false);
            if (body is null)
            {
                await Problem.Write(context, StatusCodes.Status400BadRequest, "incomplete_body", "The upload ended early.").ConfigureAwait(false);
                return;
            }

            // CPU-bound library call off the request thread; the token stops mode 2 within 4,096 blocks of a client abort.
            await Task.Run(() => operation(body, ct), ct).ConfigureAwait(false);
        }
        catch (ContainerFormatException ex)
        {
            await Problem.Write(context, StatusCodes.Status422UnprocessableEntity, "format_rejected", "This file is not a valid .dcl container.", ex.Reason.ToString()).ConfigureAwait(false);
        }
        catch (DecryptionFailedException)
        {
            await Problem.Write(context, StatusCodes.Status422UnprocessableEntity, "decryption_failed", "Decryption failed: wrong key, or the container was modified.").ConfigureAwait(false);
        }
        catch (PlatformNotSupportedException)
        {
            await Problem.Write(context, StatusCodes.Status501NotImplemented, "unsupported_algorithm", "This algorithm is not available on this computer. No other algorithm is used instead.").ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The client went away: nothing to answer, no output exists.
        }
        catch (Exception ex) when (ex is IOException or Microsoft.AspNetCore.Connections.ConnectionResetException or BadHttpRequestException)
        {
            context.Abort();
        }
        finally
        {
            if (body is not null)
            {
                CryptographicOperations.ZeroMemory(body);
            }

            gate.Exit();
        }
    }

    private static async Task WriteBinary(HttpContext context, byte[] data, string name, TimeSpan? kernel)
    {
        var response = context.Response;
        if (kernel is { } k)
        {
            SetTiming(context, k);
        }

        response.ContentType = Octet;
        response.ContentLength = data.Length;
        response.Headers.ContentDisposition = $"attachment; filename=\"{name}\"";
        await response.Body.WriteAsync(data, context.RequestAborted).ConfigureAwait(false);
    }

    private static void SetTiming(HttpContext context, TimeSpan kernel) =>
        context.Response.Headers["Server-Timing"] = string.Create(CultureInfo.InvariantCulture, $"kernel;dur={kernel.TotalMilliseconds:0.###}");
}

/// <summary>Verification result.</summary>
internal sealed record VerifyResult(bool Authentic);

/// <summary>Public header view. Every field is unauthenticated: anyone can write such a header.</summary>
internal sealed record InspectView(
    bool Authenticated,
    int FormatVersion,
    string Mode,
    int ModeCode,
    string Aead,
    int AeadCode,
    string AeadName,
    bool AeadSupported,
    int KeyScheduleVersion,
    int GeneratorVersion,
    int PayloadLength,
    long ContainerLength,
    int PlaintextMinLength,
    int PlaintextMaxLength,
    string SaltHex,
    string NonceHex,
    string SeedHex,
    ProfileView? Profile);
