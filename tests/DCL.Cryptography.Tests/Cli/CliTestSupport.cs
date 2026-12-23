using System.Security.Cryptography;
using DCL.Cli;
using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>A private temp directory plus helpers that run the CLI in-process. Test material only.</summary>
internal sealed class CliSandbox : IDisposable
{
    public CliSandbox()
    {
        Root = Path.Combine(Path.GetTempPath(), "dcl-cli-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string Root { get; }

    public static bool AesSupported => AesGcm.IsSupported;

    public static bool ChaChaSupported => ChaCha20Poly1305.IsSupported;

    public string P(params string[] parts) => Path.Combine([Root, .. parts]);

    public string Dir(string name)
    {
        var path = P(name);
        Directory.CreateDirectory(path);
        return path;
    }

    public (int Code, string Out, string Err) Run(params string[] args) => Run(null, null, args);

    internal (int Code, string Out, string Err) Run(Func<AeadAlgorithm, bool>? probe, WriteHooks? hooks, params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = CliApp.Run(args, stdout, stderr, probe, hooks);
        return (code, stdout.ToString(), stderr.ToString());
    }

    public string NewKey(string name = "key.bin")
    {
        var path = P(name);
        var r = Run("keygen", "--out", path);
        Assert.Equal(0, r.Code);
        return path;
    }

    public static string Sha(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    public static string Sha(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    /// <summary>Every entry below <paramref name="directory"/> with its length and SHA-256 (directories marked), sorted: equal snapshots mean nothing was created, removed or modified.</summary>
    public static string[] Snapshot(string directory) => Directory
        .EnumerateFileSystemEntries(directory, "*", SearchOption.AllDirectories)
        .Order(StringComparer.Ordinal)
        .Select(path =>
        {
            var relative = Path.GetRelativePath(directory, path);
            if (Directory.Exists(path))
            {
                return relative + "/";
            }

            var bytes = File.ReadAllBytes(path);
            return $"{relative} {bytes.Length} {Sha(bytes)}";
        })
        .ToArray();

    /// <summary>
    /// Whether <paramref name="marker"/> occurs in any file below the recursive roots (all of them, every subdirectory), in files of the system temp directory and the current
    /// directory written since <paramref name="sinceUtc"/> (where a stray temp file or a misdirected output would land), except the paths in <paramref name="exclude"/>.
    /// </summary>
    public static bool ScanForMarker(byte[] marker, DateTime sinceUtc, IEnumerable<string> recursiveRoots, params string[] exclude)
    {
        var skip = new HashSet<string>(exclude.Select(Path.GetFullPath), StringComparer.OrdinalIgnoreCase);
        IEnumerable<string> Candidates()
        {
            foreach (var root in recursiveRoots)
            {
                foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                {
                    yield return file;
                }
            }

            foreach (var top in new[] { Path.GetTempPath(), Directory.GetCurrentDirectory() }.Distinct())
            {
                foreach (var file in Directory.EnumerateFiles(top))
                {
                    if (File.GetLastWriteTimeUtc(file) >= sinceUtc)
                    {
                        yield return file;
                    }
                }
            }
        }

        foreach (var file in Candidates())
        {
            if (skip.Contains(Path.GetFullPath(file)))
            {
                continue;
            }

            try
            {
                if (new FileInfo(file).Length == 0)
                {
                    continue; // nothing to find; on Unix this also skips named pipes (stale .NET debugger pipes in /tmp), whose open would block forever
                }

                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var data = new byte[stream.Length];
                stream.ReadExactly(data);
                if (data.AsSpan().IndexOf(marker) >= 0)
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Another process's file: it cannot be ours.
            }
        }

        return false;
    }

    public string[] Files(string directory) => Directory.GetFileSystemEntries(directory, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).ToArray();

    public void Dispose()
    {
        try
        {
            Directory.Delete(Root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Test temp directory only.
        }
    }
}
