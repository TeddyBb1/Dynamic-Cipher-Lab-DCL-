using System.Security.Cryptography;

namespace DCL.Cli;

/// <summary>Test seams of <see cref="OutputWriter"/>; both callbacks receive the temp file path.</summary>
internal sealed class WriteHooks
{
    /// <summary>Gets or sets a callback run after each 64 KiB chunk was handed to the temp file (argument: bytes written so far).</summary>
    public Action<long>? AfterChunk { get; init; }

    /// <summary>Gets or sets a callback run after the temp file is complete (flushed), just before the final move.</summary>
    public Action<string>? AfterTempWritten { get; init; }

    /// <summary>Gets or sets a callback run after the temp file was zero-filled and closed, just before it is deleted.</summary>
    public Action<string>? BeforeDelete { get; init; }
}

/// <summary>
/// Create-only output: a temp file in the destination directory (hidden and temporary where the platform supports it), then a move without overwrite.
/// One handle is used from creation to the end: the data is written through it, the temp file is renamed while it is open (FileShare.Delete), and a
/// failed or interrupted write zero-fills the file through that same handle before it is deleted. Never touches a pre-existing file.
/// A <c>kill -9</c> (or power loss) can still leave a <c>.dcl-*.tmp</c> file behind; Ctrl+C is handled by <see cref="AbortPending"/>.
/// </summary>
internal static class OutputWriter
{
    private const int ChunkSize = 64 * 1024;
    private static readonly object WriteLock = new(); // serializes writes (one pending temp file at a time)
    private static readonly object Gate = new(); // protects the pending state and the final move; held only briefly, never during the data write
    private static Pending? _pending;
    private static bool _closed;
    private static bool _published;

    /// <summary>State of the write in progress. Only the writing thread touches the file; the Ctrl+C handler only sets <see cref="CancelRequested"/> and waits.</summary>
    private sealed class Pending
    {
        public volatile bool CancelRequested;

        public ManualResetEventSlim Done { get; } = new(false);
    }

    /// <summary>Returns the full output path after validating it, checking that nothing exists there and that its directory exists.</summary>
    public static string RequireFresh(string path)
    {
        var full = PathGuard.ValidateOutput(path);
        if (File.Exists(full) || Directory.Exists(full))
        {
            throw new CliException(CliApp.IoError, "the output already exists; refusing to overwrite it");
        }

        var directory = Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
        {
            throw new CliException(CliApp.IoError, "the output directory does not exist");
        }

        return full;
    }

    /// <summary>
    /// Writes <paramref name="data"/> to a new file at <paramref name="path"/>; on any failure no output and no temp file remains. The data is written in
    /// 64 KiB chunks; a cancel request (<see cref="AbortPending"/>) is honoured between chunks and before the final move, by this thread, which zero-fills
    /// and deletes its own temp file. Once the move has happened the output is complete and is kept.
    /// </summary>
    /// <param name="path">The output path.</param>
    /// <param name="data">The complete content.</param>
    /// <param name="hooks">Test seams.</param>
    /// <param name="ownerOnly">Create the temp file with owner-only permissions (Windows: protected ACL for the current user; Unix: mode 0600) and read them back before
    /// the first byte is written (D-11, used for decrypted data). The published file keeps them. Otherwise the directory's ACL or the umask applies.</param>
    /// <returns>Null, or the second name of the finished output that could not be removed (Unix link fallback only).</returns>
    public static string? WriteNew(string path, ReadOnlySpan<byte> data, WriteHooks? hooks, bool ownerOnly = false) =>
        WriteNew(path, data, hooks, ownerOnly, allowUnprotected: false, out _);

    /// <summary>As the other overload; with <paramref name="ownerOnly"/>, a file system that ignores the permissions is refused before anything is written, unless <paramref name="allowUnprotected"/>.</summary>
    /// <param name="path">The output path.</param>
    /// <param name="data">The complete content.</param>
    /// <param name="hooks">Test seams.</param>
    /// <param name="ownerOnly">See the other overload.</param>
    /// <param name="allowUnprotected">Write anyway when the permissions were not applied.</param>
    /// <param name="unprotected">Set when <paramref name="ownerOnly"/> was requested and the file is not owner-only.</param>
    /// <returns>Null, or the second name of the finished output that could not be removed.</returns>
    public static string? WriteNew(string path, ReadOnlySpan<byte> data, WriteHooks? hooks, bool ownerOnly, bool allowUnprotected, out bool unprotected)
    {
        unprotected = false;
        var full = RequireFresh(path);
        var directory = Path.GetDirectoryName(full)!;
        var temp = Path.Combine(directory, ".dcl-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)) + ".tmp");
        lock (WriteLock)
        {
            var state = new Pending();
            FileStream? stream = null;
            var moved = false;
            var linkAttempted = false;
            string? leftover = null;
            long written = 0; // bytes handed to the file so far: only these are zero-filled on a failure
            try
            {
                lock (Gate)
                {
                    if (_closed)
                    {
                        throw new CliException(CliApp.Cancelled, "the operation was cancelled");
                    }

                    try
                    {
                        stream = ownerOnly
                            ? KeyFiles.OpenRestricted(temp, FileShare.Delete) // the permissions are part of the creation: no moment with inherited ones
                            : new FileStream(temp, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.Delete, BufferSize = 1 });
                    }
                    catch (PathTooLongException)
                    {
                        throw new CliException(CliApp.Usage, "the output path is too long for the temporary file next to it; use a shorter directory or file name");
                    }

                    _pending = state;
                }

                if (ownerOnly && !KeyFiles.CheckOwnerOnly(stream))
                {
                    // Read back through the handle: FAT, exFAT and some network or bridge file systems accept the request and ignore it.
                    if (!allowUnprotected)
                    {
                        throw new CliException(CliApp.IoError, "the file system does not enforce owner-only permissions, so the decrypted file would be readable by others; nothing was written. Choose another location or pass --allow-unprotected");
                    }

                    unprotected = true;
                }

                SetHidden(temp, hidden: true);
                for (var done = 0; done < data.Length; done += ChunkSize)
                {
                    ThrowIfCancelled(state);
                    var chunk = data.Slice(done, Math.Min(ChunkSize, data.Length - done));
                    written = done + chunk.Length;
                    stream.Write(chunk);
                    hooks?.AfterChunk?.Invoke(written);
                }

                stream.Flush(true);
                hooks?.AfterTempWritten?.Invoke(temp);
                lock (Gate)
                {
                    ThrowIfCancelled(state);
                    SetHidden(temp, hidden: false);
                    leftover = FilePublisher.Publish(temp, full, ref linkAttempted) ? null : temp;
                    moved = true;
                    _published = true;
                    _pending = null;
                }

                return leftover;
            }
            catch
            {
                if (!moved && stream is not null)
                {
                    // Only a file this call created is ever deleted. After a link attempt it is not zero-filled: on NFS link can report a failure although it
                    // succeeded, and then the temp file and the published output are the same file (review finding 1).
                    Discard(stream, temp, linkAttempted ? 0 : written, hooks);
                }

                throw;
            }
            finally
            {
                lock (Gate)
                {
                    if (ReferenceEquals(_pending, state))
                    {
                        _pending = null;
                    }
                }

                if (moved)
                {
                    try
                    {
                        stream!.Dispose(); // the output is complete; a failure to close the handle must not delete or report it as missing
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // The data was flushed before the move.
                    }
                }

                state.Done.Set();
            }
        }
    }

    /// <summary>
    /// Called from the Ctrl+C handler (another thread): asks the write in progress to stop and waits (without a timeout) until that write has zero-filled and
    /// deleted its temp file, or completed its move. Returns whether a write was pending. Must not be called from the writing thread itself.
    /// </summary>
    public static bool AbortPending()
    {
        Pending? state;
        lock (Gate)
        {
            state = _pending;
            if (state is null)
            {
                return false;
            }

            state.CancelRequested = true;
        }

        state.Done.Wait(); // no timeout (review F2a): exiting before the writer scrubbed its temp file could leave plaintext on slow media
        return true;
    }

    /// <summary>Gets a value indicating whether this process has completed an output: a later signal must not report it as cancelled.</summary>
    public static bool Published
    {
        get
        {
            lock (Gate)
            {
                return _published;
            }
        }
    }

    /// <summary>Makes a file that another class writes (the key file) take part in cancellation: a signal waits until it is committed or removed.</summary>
    /// <returns>The scope; dispose it on the same thread.</returns>
    public static TrackedWrite Track() => new();

    /// <summary>Gets a value indicating whether the write in progress has received a cancel request (test seam).</summary>
    internal static bool PendingCancelRequested
    {
        get
        {
            lock (Gate)
            {
                return _pending?.CancelRequested == true;
            }
        }
    }

    /// <summary>Test seam: re-opens the writer after <see cref="CloseForCancel"/> (the real process exits instead).</summary>
    internal static void ReopenForTests()
    {
        lock (Gate)
        {
            _published = false;
            _closed = false;
        }
    }

    /// <summary>Called first by the Ctrl+C handler: no write may start after it (the process is about to exit).</summary>
    public static void CloseForCancel()
    {
        lock (Gate)
        {
            _closed = true;
        }
    }

    /// <summary>The scope returned by <see cref="Track"/>.</summary>
    internal sealed class TrackedWrite : IDisposable
    {
        private readonly Pending _state = new();

        public TrackedWrite()
        {
            Monitor.Enter(WriteLock);
            lock (Gate)
            {
                if (!_closed)
                {
                    _pending = _state;
                    return;
                }
            }

            Monitor.Exit(WriteLock);
            throw new CliException(CliApp.Cancelled, "the operation was cancelled");
        }

        /// <summary>Declares the file complete, or throws if a cancellation was requested before.</summary>
        public void Commit()
        {
            lock (Gate)
            {
                ThrowIfCancelled(_state);
                _published = true;
                _pending = null;
            }
        }

        public void Dispose()
        {
            lock (Gate)
            {
                if (ReferenceEquals(_pending, _state))
                {
                    _pending = null;
                }
            }

            _state.Done.Set();
            Monitor.Exit(WriteLock);
        }
    }

    private static void ThrowIfCancelled(Pending state)
    {
        if (state.CancelRequested)
        {
            throw new CliException(CliApp.Cancelled, "the write was cancelled");
        }
    }

    /// <summary>Zero-fills the file through its still-open handle (no reopen by path), closes it and deletes it. Best effort; never throws.</summary>
    internal static void Discard(FileStream? stream, string path, long length, WriteHooks? hooks)
    {
        try
        {
            if (stream is not null)
            {
                ZeroFill(stream, length);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException or NotSupportedException)
        {
            // Best effort: the delete below still runs.
        }
        finally
        {
            try
            {
                stream?.Dispose();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The handle could not be flushed; the delete below still runs.
            }
            finally
            {
                try
                {
                    hooks?.BeforeDelete?.Invoke(path);
                }
                finally
                {
                    try
                    {
                        File.Delete(path);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // Nothing more can be done.
                    }
                }
            }
        }
    }

    private static void ZeroFill(FileStream stream, long length)
    {
        stream.Position = 0;
        var zeros = new byte[(int)Math.Min(Math.Max(length, 1), ChunkSize)];
        for (long done = 0; done < length;)
        {
            var n = (int)Math.Min(zeros.Length, length - done);
            stream.Write(zeros, 0, n);
            done += n;
        }

        stream.Flush(true);
    }

    private static void SetHidden(string temp, bool hidden)
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the leading dot hides it; there are no such attributes to set
        }

        try
        {
            File.SetAttributes(temp, hidden ? FileAttributes.Hidden | FileAttributes.Temporary : FileAttributes.Normal);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
        {
            // Attributes are a convenience; the file is still removed on failure.
        }
    }
}
