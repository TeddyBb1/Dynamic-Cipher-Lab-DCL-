using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cli;

/// <summary>
/// The in-process entry point of the DCL M07 demonstrator. Commands: keygen, encrypt, decrypt, verify, profile, info, platform.
/// Exit codes: 0 ok, 2 usage, 3 format rejected, 4 decryption or authentication failed, 5 other IO.
/// Existing files are never overwritten or deleted; messages never contain key, plaintext or derived bytes.
/// </summary>
public static class CliApp
{
    /// <summary>Exit code: success.</summary>
    public const int Ok = 0;

    /// <summary>Exit code: usage error (also a wrong-size key file or an input above the 64 MiB cap).</summary>
    public const int Usage = 2;

    /// <summary>Exit code: the envelope format was rejected (public structure, before any key use).</summary>
    public const int Format = 3;

    /// <summary>Exit code: decryption or authentication failed.</summary>
    public const int AuthFailed = 4;

    /// <summary>Exit code: other IO or platform error (including an output that already exists).</summary>
    public const int IoError = 5;

    /// <summary>Exit code: cancelled by Ctrl+C (a write in progress was stopped and its temp file removed).</summary>
    public const int Cancelled = 130;

    private const string UsageText = """
        usage: dcl <command> [options]
          keygen   --out <keyfile>
          encrypt  --key <keyfile> --in <file> --out <file.dclx> [--mode aead|dcl] [--aead aes|chacha]
          decrypt  --key <keyfile> --in <file.dclx> --out <file>
          verify   --key <keyfile> --in <file.dclx>
          profile  --out <file.txt>
          info     --in <file.dclx>
          platform [--out <file.txt>]
        defaults: --mode dcl --aead aes. An output path that exists is never overwritten (exit 5); output paths with ':' (NTFS streams), device names or device namespaces are refused (exit 2).
        notes: key files are exactly 32 raw bytes made by keygen. Ctrl+C removes the temp output (exit 130); a hard kill can leave a .dcl-*.tmp file.
        exit codes: 0 ok, 2 usage, 3 format rejected, 4 decryption/authentication failed, 5 other IO.
        """;

    /// <summary>Runs one command line.</summary>
    /// <param name="args">The arguments (command first).</param>
    /// <param name="stdout">Receives normal output.</param>
    /// <param name="stderr">Receives error messages.</param>
    /// <returns>The exit code.</returns>
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr) => Run(args, stdout, stderr, null, null);

    internal static int Run(string[] args, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool>? isSupported, WriteHooks? hooks)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        try
        {
            if (args.Length == 0)
            {
                stderr.WriteLine(UsageText);
                return Usage;
            }

            var probe = isSupported ?? DefaultProbe;
            switch (args[0])
            {
                case "help" or "--help" or "-h":
                    stdout.WriteLine(UsageText);
                    return Ok;
                case "keygen":
                    return Keygen(Options.Parse(args, ["--out"], ["--out"]), stdout, stderr);
                case "encrypt":
                    return Encrypt(Options.Parse(args, ["--key", "--in", "--out", "--mode", "--aead"], ["--key", "--in", "--out"]), stdout, stderr, probe, hooks);
                case "decrypt":
                    return Decrypt(Options.Parse(args, ["--key", "--in", "--out"], ["--key", "--in", "--out"]), stdout, stderr, probe, hooks);
                case "verify":
                    return Verify(Options.Parse(args, ["--key", "--in"], ["--key", "--in"]), stdout, stderr, probe);
                case "profile":
                    return Profile(Options.Parse(args, ["--out"], ["--out"]), stdout, hooks);
                case "info":
                    return Info(Options.Parse(args, ["--in"], ["--in"]), stdout);
                case "platform":
                    return Platform(Options.Parse(args, ["--out"], []), stdout, hooks);
                default:
                    throw new CliException(Usage, $"unknown command '{args[0]}'");
            }
        }
        catch (CliException ex)
        {
            stderr.WriteLine("error: " + ex.Message);
            return ex.ExitCode;
        }
        catch (EnvelopeFormatException ex)
        {
            stderr.WriteLine($"error: envelope format rejected: {ex.Reason}");
            return Format;
        }
        catch (DecryptionFailedException)
        {
            stderr.WriteLine("error: " + DecryptionFailedException.ConstantMessage);
            return AuthFailed;
        }
        catch (PlatformNotSupportedException)
        {
            stderr.WriteLine("error: the requested AEAD algorithm is not supported on this platform (no fallback)");
            return IoError;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            stderr.WriteLine($"error: IO failure ({ex.GetType().Name}): {ex.Message}");
            return IoError;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            stderr.WriteLine($"error: unexpected failure ({ex.GetType().Name})");
            return IoError;
        }
    }

    private static bool DefaultProbe(AeadAlgorithm algorithm) =>
        algorithm == AeadAlgorithm.Aes256Gcm ? AesGcm.IsSupported : ChaCha20Poly1305.IsSupported;

    private static int Keygen(Options o, TextWriter stdout, TextWriter stderr)
    {
        var restricted = KeyFiles.Create(o.Get("--out"));
        if (!restricted)
        {
            stderr.WriteLine("warning: could not restrict the key file permissions; restrict them manually");
        }

        stdout.WriteLine("key file created (32 random bytes, contents not shown)");
        return Ok;
    }

    private static int Encrypt(Options o, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool> probe, WriteHooks? hooks)
    {
        var mode = o.GetOrDefault("--mode", "dcl") switch
        {
            "dcl" => DclMode.DclInsideAead,
            "aead" => DclMode.AeadOnly,
            _ => throw new CliException(Usage, "--mode must be 'aead' or 'dcl'"),
        };
        var algorithm = o.GetOrDefault("--aead", "aes") switch
        {
            "aes" => AeadAlgorithm.Aes256Gcm,
            "chacha" => AeadAlgorithm.ChaCha20Poly1305,
            _ => throw new CliException(Usage, "--aead must be 'aes' or 'chacha'"),
        };
        var output = OutputWriter.RequireFresh(o.Get("--out"));
        if (!probe(algorithm))
        {
            throw new CliException(IoError, "the requested AEAD algorithm is not supported on this platform (no fallback)");
        }

        byte[]? key = null;
        byte[]? plaintext = null;
        byte[]? envelope = null;
        using var guard = CancelGuard.Register();
        try
        {
            key = InputFiles.ReadKey(o.Get("--key"), stderr.WriteLine);
            plaintext = InputFiles.ReadAll(o.Get("--in"), EnvelopeLimits.MaxPlaintextLength, Usage, "the input exceeds the 64 MiB limit");
            envelope = DclEnvelope.Encrypt(key, plaintext, new EncryptionOptions(mode, algorithm));
            OutputWriter.WriteNew(output, envelope, hooks);
            stdout.WriteLine($"encrypted {plaintext.Length} bytes into {envelope.Length} bytes (mode {(byte)mode}, aead {(byte)algorithm})");
            return Ok;
        }
        finally
        {
            Zero(key);
            Zero(plaintext);
            Zero(envelope);
        }
    }

    private static int Decrypt(Options o, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool> probe, WriteHooks? hooks)
    {
        var output = OutputWriter.RequireFresh(o.Get("--out"));
        byte[]? key = null;
        byte[]? plaintext = null;
        using var guard = CancelGuard.Register();
        try
        {
            var envelope = ReadEnvelope(o.Get("--in"), probe);
            key = InputFiles.ReadKey(o.Get("--key"), stderr.WriteLine);
            plaintext = DclEnvelope.Decrypt(key, envelope);
            OutputWriter.WriteNew(output, plaintext, hooks);
            stdout.WriteLine($"decrypted {plaintext.Length} bytes");
            return Ok;
        }
        finally
        {
            Zero(key);
            Zero(plaintext);
        }
    }

    private static int Verify(Options o, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool> probe)
    {
        var envelope = ReadEnvelope(o.Get("--in"), probe);
        byte[]? key = null;
        try
        {
            key = InputFiles.ReadKey(o.Get("--key"), stderr.WriteLine);
            if (DclEnvelope.VerifyAuthentication(key, envelope))
            {
                stdout.WriteLine("authentic (tag verified; nothing was decrypted or written)");
                return Ok;
            }

            stderr.WriteLine("error: " + DecryptionFailedException.ConstantMessage);
            return AuthFailed;
        }
        finally
        {
            Zero(key);
        }
    }

    private static int Profile(Options o, TextWriter stdout, WriteHooks? hooks)
    {
        var output = OutputWriter.RequireFresh(o.Get("--out"));
        var profile = DclEnvelope.GenerateProfile();
        var serializer = new CipherProfileSerializer(new ProfileValidator());
        var canonical = serializer.Serialize(profile);
        var sb = new StringBuilder();
        sb.AppendLine("DCL profile summary (generator V4). Public data only: a profile and its seed are not secrets.");
        sb.AppendLine($"generator_version: {profile.GeneratorVersion}");
        sb.AppendLine($"seed_hex: {Convert.ToHexStringLower(profile.Seed.AsSpan())}");
        sb.AppendLine($"rounds: {profile.Rounds.Length}");
        sb.AppendLine($"transformations: {profile.TransformationCount}");
        sb.AppendLine($"canonical_dclp_v1_bytes: {canonical.Length}");
        sb.AppendLine($"fingerprint_sha256: {Convert.ToHexStringLower(SHA256.HashData(canonical))}");
        for (var i = 0; i < profile.Rounds.Length; i++)
        {
            sb.AppendLine($"round {i + 1}: " + string.Join(", ", profile.Rounds[i].Transformations.Select(t => t.ToString())));
        }

        OutputWriter.WriteNew(output, Encoding.UTF8.GetBytes(sb.ToString()), hooks);
        stdout.WriteLine($"profile summary written ({profile.Rounds.Length} rounds, {profile.TransformationCount} transformations)");
        return Ok;
    }

    private static int Info(Options o, TextWriter stdout)
    {
        var (head, length) = InputFiles.ReadHead(o.Get("--in"), EnvelopeLimits.HeaderLength);
        var h = HeaderInfo.Parse(head, length);
        stdout.WriteLine("magic: DCLX");
        stdout.WriteLine("version: 0");
        stdout.WriteLine($"mode: {(byte)h.Mode} ({h.Mode})");
        stdout.WriteLine($"aead: {(byte)h.Algorithm} ({h.Algorithm})");
        stdout.WriteLine($"generator_version: {h.GeneratorVersion}");
        stdout.WriteLine($"salt_hex: {Convert.ToHexStringLower(h.Salt)}");
        stdout.WriteLine($"nonce_hex: {Convert.ToHexStringLower(h.Nonce)}");
        stdout.WriteLine($"seed_hex: {Convert.ToHexStringLower(h.Seed)}");
        stdout.WriteLine($"payload_length: {h.PayloadLength}");
        stdout.WriteLine($"file_length: {h.FileLength}");
        stdout.WriteLine("authenticity: not checked (info reads the public header only and never a key)");
        return Ok;
    }

    private static int Platform(Options o, TextWriter stdout, WriteHooks? hooks)
    {
        var text = PlatformReport.Build();
        if (o.Has("--out"))
        {
            OutputWriter.WriteNew(o.Get("--out"), Encoding.UTF8.GetBytes(text), hooks);
            stdout.WriteLine("platform report written");
        }
        else
        {
            stdout.Write(text);
        }

        return Ok;
    }

    private static byte[] ReadEnvelope(string path, Func<AeadAlgorithm, bool> probe)
    {
        var envelope = InputFiles.ReadAll(path, EnvelopeLimits.Overhead + (long)EnvelopeLimits.MaxPayloadLength, Format, "envelope format rejected: file exceeds the maximum envelope length");

        // The public structure is judged first (exit 3); only a well-formed envelope is then checked against the platform (exit 5).
        var header = HeaderInfo.Parse(envelope.AsSpan(0, Math.Min(envelope.Length, EnvelopeLimits.HeaderLength)), envelope.Length);
        if (!probe(header.Algorithm))
        {
            throw new CliException(IoError, "the envelope's AEAD algorithm is not supported on this platform (no fallback)");
        }

        return envelope;
    }

    private static void Zero(byte[]? data)
    {
        if (data is not null)
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    private sealed class Options
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);

        public static Options Parse(string[] args, string[] allowed, string[] required)
        {
            var o = new Options();
            for (var i = 1; i < args.Length; i += 2)
            {
                var name = args[i];
                if (Array.IndexOf(allowed, name) < 0)
                {
                    throw new CliException(Usage, $"unknown option '{name}' for '{args[0]}'");
                }

                if (i + 1 >= args.Length)
                {
                    throw new CliException(Usage, $"option '{name}' needs a value");
                }

                if (!o._values.TryAdd(name, args[i + 1]))
                {
                    throw new CliException(Usage, $"option '{name}' given twice");
                }
            }

            foreach (var name in required)
            {
                if (!o._values.ContainsKey(name))
                {
                    throw new CliException(Usage, $"missing required option '{name}'");
                }
            }

            return o;
        }

        public bool Has(string name) => _values.ContainsKey(name);

        public string Get(string name) => _values[name];

        public string GetOrDefault(string name, string fallback) => _values.TryGetValue(name, out var v) ? v : fallback;
    }
}
