using System.Security.Cryptography;
using System.Text.Json;

namespace DCL.Api;

/// <summary>JSON error body <c>{"error": code, "message": text}</c>. Messages are constant per code and never contain key, plaintext or derived bytes.</summary>
internal static class Problem
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public static Task Write(HttpContext context, int status, string code, string message, string? reason = null)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return Task.CompletedTask;
        }

        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        return context.Response.WriteAsJsonAsync(new ErrorBody(code, message, reason), Json, context.RequestAborted);
    }
}

/// <summary>The error body.</summary>
/// <param name="Error">Stable machine-readable code.</param>
/// <param name="Message">Short human-readable text.</param>
/// <param name="Reason">For <c>format_rejected</c>: the public structural reason.</param>
internal sealed record ErrorBody(string Error, string Message, string? Reason);

/// <summary>
/// Bounds concurrent cryptographic operations (M11 section 10). A request that finds every slot taken is refused at once with 503 instead of queueing, so memory is
/// bounded by <c>MaxConcurrent x (request body + output)</c>, about 3 x 64 MiB per slot, and CPU by the slots times the library's parallel-decryption workers (at most 8).
/// The slot is taken before the request body is allocated.
/// </summary>
internal sealed class OperationGate(int maxConcurrent) : IDisposable
{
    private readonly SemaphoreSlim _slots = new(maxConcurrent, maxConcurrent);

    public int MaxConcurrent { get; } = maxConcurrent;

    public int InUse => MaxConcurrent - _slots.CurrentCount;

    public bool TryEnter() => _slots.Wait(0);

    public void Exit() => _slots.Release();

    public void Dispose() => _slots.Dispose();
}

/// <summary>Reads a request body of a declared, already bounded length into one pinned array. The caller zeroes it.</summary>
internal static class BoundedBody
{
    /// <summary>Returns the body, or <see langword="null"/> if the client sent fewer bytes than declared. Never reads more than <paramref name="length"/> bytes.</summary>
    public static async Task<byte[]?> ReadAsync(HttpRequest request, int length, CancellationToken cancellationToken)
    {
        var buffer = GC.AllocateUninitializedArray<byte>(length, pinned: true); // pinned: no relocated, unzeroed copy of key or plaintext
        var read = 0;
        try
        {
            while (read < length)
            {
                var n = await request.Body.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw;
        }

        if (read != length)
        {
            CryptographicOperations.ZeroMemory(buffer);
            return null;
        }

        return buffer;
    }
}
