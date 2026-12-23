using System.Text;

namespace DCL.Cli;

/// <summary>
/// Validation of user-supplied file paths. Output paths must name a plain new file: no NTFS alternate data stream (a colon), no device
/// namespace (<c>\\.\</c>, <c>\\?\</c>), no reserved device name (CON, NUL, COM1, ...), no characters that are invalid in a file name and no component that
/// the operating system would silently rewrite (trailing space or dot). For the file name itself the Windows rules apply on every platform, so an output can always be
/// copied to a Windows system; the directories above it exist already and are judged by the rules of the running system only. Every violation is a usage error (exit 2) raised before anything is touched.
/// </summary>
internal static class PathGuard
{
    /// <summary>The longest file name component accepted (NTFS: 255 UTF-16 units; elsewhere 255 UTF-8 bytes).</summary>
    public const int MaxNameLength = 255;

    private static readonly System.Buffers.SearchValues<char> InvalidNameChars = System.Buffers.SearchValues.Create("\"<>|*?\\/");

    private static readonly string[] ReservedBase = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"];

    /// <summary>Returns the full path of a valid new output file or throws a usage <see cref="CliException"/>.</summary>
    public static string ValidateOutput(string path)
    {
        RejectNamespaces(path, "output");

        // Judged on the text as typed: GetFullPath on Windows silently strips a trailing dot or space, which would name a different file.
        var typed = path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)[^1];
        if (typed.EndsWith(' ') || typed.EndsWith('.'))
        {
            throw new CliException(CliApp.Usage, "the output file name must not end with a space or a dot");
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException(CliApp.Usage, "the output path is invalid or too long");
        }

        RejectNamespaces(full, "output");
        var root = Path.GetPathRoot(full) ?? string.Empty;
        var rest = full[root.Length..];
        if (rest.Length == 0)
        {
            throw new CliException(CliApp.Usage, "the output path does not name a file");
        }

        var components = rest.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        for (var i = 0; i < components.Length; i++)
        {
            var component = components[i];
            if (component.Length == 0 || (i < components.Length - 1 && !OperatingSystem.IsWindows()))
            {
                continue;
            }

            if (component.Contains(':'))
            {
                throw new CliException(CliApp.Usage, "the output path contains ':' (an NTFS alternate data stream or drive syntax is not accepted)");
            }

            if (component.AsSpan().ContainsAny(InvalidNameChars) || component.Any(char.IsControl))
            {
                throw new CliException(CliApp.Usage, "the output path contains a character that is not valid in a file name");
            }

            if (IsReservedDeviceName(component))
            {
                throw new CliException(CliApp.Usage, "the output path contains a reserved device name (CON, NUL, PRN, AUX, COM1-9, LPT1-9)");
            }
        }

        var name = Path.GetFileName(full);
        if (name.Length == 0)
        {
            throw new CliException(CliApp.Usage, "the output path does not name a file");
        }

        if (name.EndsWith(' ') || name.EndsWith('.'))
        {
            throw new CliException(CliApp.Usage, "the output file name must not end with a space or a dot");
        }

        var length = OperatingSystem.IsWindows() ? name.Length : Encoding.UTF8.GetByteCount(name);
        if (length > MaxNameLength)
        {
            throw new CliException(CliApp.Usage, $"the output file name is longer than {MaxNameLength} characters (the operating system limit)");
        }

        return full;
    }

    /// <summary>Rejects the Win32 device and extended-length namespaces (<c>\\.\</c>, <c>\\?\</c>, also with forward slashes).</summary>
    public static void RejectNamespaces(string path, string what)
    {
        var normalized = path.Replace('/', '\\');
        if (normalized.StartsWith(@"\\.\", StringComparison.Ordinal) || normalized.StartsWith(@"\\?\", StringComparison.Ordinal) || normalized.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new CliException(CliApp.Usage, $"the {what} path uses a device or extended-length namespace, which is not accepted");
        }
    }

    /// <summary>True when the component names a Windows device, with or without an extension or trailing blanks (<c>NUL</c>, <c>nul.txt</c>, <c>COM1 .x</c>).</summary>
    public static bool IsReservedDeviceName(string component)
    {
        var stem = component.TrimEnd(' ', '.');
        var dot = stem.IndexOf('.', StringComparison.Ordinal);
        if (dot >= 0)
        {
            stem = stem[..dot];
        }

        stem = stem.TrimEnd(' ');
        if (stem.Length == 0)
        {
            return false;
        }

        foreach (var reserved in ReservedBase)
        {
            if (stem.Equals(reserved, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)))
        {
            var d = stem[3];
            return d is >= '1' and <= '9' or '\u00B9' or '\u00B2' or '\u00B3';
        }

        return false;
    }
}
