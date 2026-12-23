using System.Security.Cryptography;

namespace DCL.Cli;

/// <summary>Read-only input access (FileShare.Read, never written) and the key file reader. An input must be seekable and deliver exactly its reported length, so pipes and endless devices are refused (<c>/dev/null</c> reads as an empty file).</summary>
internal static class InputFiles
{
    private const int MaxHintBytes = 128;

    /// <summary>Reads a whole file; a length above <paramref name="maxLength"/> is refused with <paramref name="tooLargeExit"/> before anything is allocated.</summary>
    public static byte[] ReadAll(string path, long maxLength, int tooLargeExit, string tooLargeMessage)
    {
        using var stream = Open(path);
        var length = stream.Length;
        if (length > maxLength)
        {
            throw new CliException(tooLargeExit, tooLargeMessage);
        }

        var buffer = new byte[length];
        try
        {
            stream.ReadExactly(buffer);
            RequireEnd(stream);
            return buffer;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw;
        }
    }

    /// <summary>Reads at most <paramref name="count"/> leading bytes and returns the total file length.</summary>
    public static (byte[] Head, long Length) ReadHead(string path, int count)
    {
        using var stream = Open(path);
        var length = stream.Length; // one fetch: the size used for the read is the size returned
        var head = new byte[(int)Math.Min(count, length)];
        stream.ReadExactly(head);
        return (head, length);
    }

    /// <summary>Reads a key file of exactly 32 bytes. The caller must zero the returned array in a finally block.</summary>
    /// <param name="path">The key file.</param>
    /// <param name="warn">Receives a warning line (never key bytes) when the file permissions look broader than the current user.</param>
    public static byte[] ReadKey(string path, Action<string>? warn = null)
    {
        var key = GC.AllocateArray<byte>(32, pinned: true); // pinned: the GC never relocates (and so never leaves an unzeroed copy of) the master key
        try
        {
            using var stream = Open(path);
            if (stream.Length != key.Length)
            {
                throw new CliException(CliApp.Usage, WrongKeySizeMessage(stream));
            }

            var permission = KeyFiles.PermissionWarning(path);
            if (permission is not null)
            {
                warn?.Invoke(permission);
            }

            stream.ReadExactly(key);
            RequireEnd(stream);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    /// <summary>
    /// Refuses an input that delivers more than its reported length: a file that is growing, or a Unix pseudo file (<c>/proc</c>, <c>/dev/zero</c>) that reports
    /// length 0 and would otherwise be processed silently as an empty file.
    /// </summary>
    private static void RequireEnd(FileStream stream)
    {
        if (stream.ReadByte() >= 0)
        {
            throw new CliException(CliApp.IoError, "the input is longer than its reported length (it is being written, or it is not a regular file)");
        }
    }

    private static string WrongKeySizeMessage(FileStream stream)
    {
        const string Base = "the key file must contain exactly 32 bytes";
        var length = stream.Length;
        if (length is 0 or > MaxHintBytes)
        {
            return Base;
        }

        var head = new byte[(int)length];
        try
        {
            stream.ReadExactly(head);
            var text = head.AsSpan().TrimEnd("\r\n"u8);
            var printable = text.Length > 0 && !text.ContainsAnyExceptInRange((byte)0x20, (byte)0x7E);
            if (printable)
            {
                var hex = text.Length == 64 && !text.ContainsAnyExcept("0123456789abcdefABCDEF"u8);
                return Base + (hex
                    ? ". This file contains 64 hexadecimal characters (text), not 32 raw bytes; a key file must be exactly 32 raw bytes created by 'dcl keygen'"
                    : ". This file looks like printable text, not 32 raw bytes; a key file must be exactly 32 raw bytes created by 'dcl keygen'");
            }

            return Base;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(head);
        }
    }

    private static FileStream Open(string path)
    {
        PathGuard.RejectNamespaces(path, "input");
        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException(CliApp.Usage, "the input path is invalid");
        }

        PathGuard.RejectNamespaces(full, "input"); // a bare device name such as COM1 resolves into the device namespace
        foreach (var component in full[(Path.GetPathRoot(full)?.Length ?? 0)..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            if (OperatingSystem.IsWindows() && component.Length > 0 && PathGuard.IsReservedDeviceName(component))
            {
                throw new CliException(CliApp.Usage, "the input is a device, not a regular file");
            }
        }

        if (Directory.Exists(full))
        {
            throw new CliException(CliApp.Usage, "the input is a directory, not a regular file");
        }

        try
        {
            var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan);
            if (!stream.CanSeek)
            {
                stream.Dispose();
                throw new CliException(CliApp.Usage, "the input is not a regular file (a pipe or a device cannot be read)");
            }

            return stream;
        }
        catch (NotSupportedException)
        {
            throw new CliException(CliApp.Usage, "the input is not a regular file");
        }
    }
}
