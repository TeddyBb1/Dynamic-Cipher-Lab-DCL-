namespace DCL.Cli;

/// <summary>
/// While alive, Ctrl+C zero-fills and deletes the temp output file of the write in progress (if any) and ends the process with exit code 130.
/// A hard kill (<c>kill -9</c>, power loss) cannot be handled and can leave a <c>.dcl-*.tmp</c> file in the destination directory.
/// </summary>
internal sealed class CancelGuard : IDisposable
{
    private static int _active;

    [ThreadStatic]
    private static int _activeOnThread;

    private CancelGuard()
    {
        Interlocked.Increment(ref _active);
        _activeOnThread++;
        Console.CancelKeyPress += OnCancel;
    }

    /// <summary>Gets the number of live guards (test seam: proves registration and removal).</summary>
    public static int Active => Volatile.Read(ref _active);

    /// <summary>Gets the number of live guards created on the calling thread (test seam that is not disturbed by commands running on other threads).</summary>
    public static int ActiveOnThisThread => _activeOnThread;

    public static CancelGuard Register() => new();

    public void Dispose()
    {
        Console.CancelKeyPress -= OnCancel;
        Interlocked.Decrement(ref _active);
        _activeOnThread--;
    }

    private static void OnCancel(object? sender, ConsoleCancelEventArgs e)
    {
        e.Cancel = true;
        OutputWriter.CloseForCancel(); // no new write can start
        OutputWriter.AbortPending(); // the write in progress removes its own temp file, then this returns
        // Environment.Exit does not run the main thread's finally blocks: the CLI's key and plaintext arrays are not zeroed here (the OS reclaims the pages).
        Environment.Exit(CliApp.Cancelled);
    }
}
