using System.Runtime.InteropServices;

namespace DCL.Cli;

/// <summary>
/// Publishes a finished temp file under its final name atomically and without ever replacing an existing entry (PORTABILITY_REPORT.md).
/// <c>File.Move(overwrite: false)</c> gives that only on Windows: on Unix the runtime checks for the destination and then calls <c>rename</c>, which replaces a file
/// created in between. Here Linux uses <c>renameat2(RENAME_NOREPLACE)</c> and macOS <c>renamex_np(RENAME_EXCL)</c>; where the kernel or the file system does not
/// support the flag, <c>link</c> (which also fails if the name exists) plus <c>unlink</c> is used. If that is unsupported too, publication fails: there is no unsafe fallback.
/// </summary>
internal static partial class FilePublisher
{
    private const int AtCurrentDirectory = -100; // AT_FDCWD (Linux); the paths are absolute, so it is never used to resolve
    private const uint RenameNoReplace = 1; // RENAME_NOREPLACE (Linux)
    private const uint RenameExclusive = 4; // RENAME_EXCL (macOS)
    private const int ErrorExists = 17; // EEXIST (Linux, macOS)

    /// <summary>Test seam: skips the native rename so that the <c>link</c> path is exercised on a system that supports both.</summary>
    [field: ThreadStatic]
    internal static bool ForceLinkForTests { get; set; }

    /// <summary>Test seam: a successful <c>link</c> is reported as "exists", as an NFS client can do after a retransmission.</summary>
    [field: ThreadStatic]
    internal static bool MisreportLinkForTests { get; set; }

    /// <summary>Moves <paramref name="temp"/> to <paramref name="destination"/> (same directory).</summary>
    /// <param name="temp">The finished temporary file.</param>
    /// <param name="destination">The final name.</param>
    /// <param name="linkAttempted">Set before <c>link</c> is called. If the call then throws, the destination can still be the same file as <paramref name="temp"/> (NFS); otherwise an exception means that nothing was published.</param>
    /// <returns>False if the output is published but its temporary name could not be removed.</returns>
    /// <exception cref="CliException">The destination exists, or the file system offers no atomic no-overwrite publication.</exception>
    /// <exception cref="IOException">The operating system refused the move.</exception>
    public static bool Publish(string temp, string destination, ref bool linkAttempted)
    {
        if (OperatingSystem.IsWindows())
        {
            File.Move(temp, destination, overwrite: false); // MoveFileEx without MOVEFILE_REPLACE_EXISTING
            return true;
        }

        if (!ForceLinkForTests && TryNativeRename(temp, destination, out var error))
        {
            if (error == 0)
            {
                return true;
            }

            throw Failure(error);
        }

        linkAttempted = true; // from here on both names may be one file, whatever link reports
        if (Link(temp, destination) != 0 || MisreportLinkForTests)
        {
            throw Failure(MisreportLinkForTests ? ErrorExists : Marshal.GetLastPInvokeError());
        }

        // Published: from here on the temp name is only a second name of the finished output, so it must never be zero-filled; a failure to remove it is not an error of the output.
        return Unlink(temp) == 0;
    }

    /// <summary>Returns false when the exclusive rename itself is unavailable (kernel, libc or file system); otherwise the errno (0 = done).</summary>
    private static bool TryNativeRename(string temp, string destination, out int error)
    {
        error = 0;
        try
        {
            int result;
            if (OperatingSystem.IsLinux())
            {
                result = RenameAt2(AtCurrentDirectory, temp, AtCurrentDirectory, destination, RenameNoReplace);
            }
            else if (OperatingSystem.IsMacOS())
            {
                result = RenameXNp(temp, destination, RenameExclusive);
            }
            else
            {
                return false;
            }

            error = result == 0 ? 0 : Marshal.GetLastPInvokeError();
            return !IsUnsupported(error);
        }
        catch (EntryPointNotFoundException)
        {
            return false; // an old C library without the function
        }
    }

    /// <summary>EINVAL, ENOSYS, EOPNOTSUPP/ENOTSUP: the flag is not supported here (the numbers differ between Linux and macOS).</summary>
    private static bool IsUnsupported(int error) => OperatingSystem.IsMacOS() ? error is 22 or 45 or 78 or 102 : error is 1 or 22 or 38 or 95; // EPERM: a sandbox that blocks the call

    private static Exception Failure(int error) => error == ErrorExists
        ? new CliException(CliApp.IoError, "the output already exists; refusing to overwrite it")
        : new IOException($"the output could not be published atomically without overwriting (errno {error}: {Marshal.GetPInvokeErrorMessage(error)})");

    [LibraryImport("libc", EntryPoint = "renameat2", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int RenameAt2(int oldDirectory, string oldPath, int newDirectory, string newPath, uint flags);

    [LibraryImport("libc", EntryPoint = "renamex_np", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int RenameXNp(string from, string to, uint flags);

    [LibraryImport("libc", EntryPoint = "link", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int Link(string oldPath, string newPath);

    [LibraryImport("libc", EntryPoint = "unlink", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int Unlink(string path);
}
