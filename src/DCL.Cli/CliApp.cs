using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cli;

/// <summary>
/// The in-process entry point of the DCL command line. Commands: keygen, encrypt, decrypt, verify, inspect, profile, platform.
/// Exit codes: 0 ok, 2 usage, 3 format rejected, 4 decryption or authentication failed, 5 other IO, 130 cancelled.
/// Existing files are never overwritten or deleted; messages never contain key, plaintext or derived bytes.
/// </summary>
public static class CliApp
{
    /// <summary>Exit code: success.</summary>
    public const int Ok = 0;

    /// <summary>Exit code: usage error (also a wrong-size key file or an input above the 64 MiB cap).</summary>
    public const int Usage = 2;

    /// <summary>Exit code: the container format was rejected (public structure, before any key use).</summary>
    public const int Format = 3;

    /// <summary>Exit code: decryption or authentication failed.</summary>
    public const int AuthFailed = 4;

    /// <summary>Exit code: other IO or platform error (including an output that already exists).</summary>
    public const int IoError = 5;

    /// <summary>Exit code: cancelled by Ctrl+C (a write in progress was stopped and its temp file removed).</summary>
    public const int Cancelled = 130;

    private const string UsageText = """
        dcl: file encryption with the .dcl container (format version 1)

        usage: dcl <command> [options]
          keygen    create a new random 32-byte key file
          encrypt   encrypt a file into a new .dcl container
          decrypt   authenticate a container and recover the original file
          verify    check that a container is authentic for a key; writes nothing
          inspect   show the public header of a container (no key needed)
          profile   write a sample experimental DCL-128 profile (public data)
          platform  report the algorithms this platform supports
        'dcl help <command>' or 'dcl <command> --help' shows the options; 'dcl --version' the versions.

        Existing files are never overwritten and inputs are never modified. Ctrl+C removes a partial output (a hard kill can leave a .dcl-*.tmp file).
        exit codes: 0 ok, 2 usage, 3 format rejected, 4 decryption/authentication failed, 5 IO or platform error, 130 cancelled.
        """;

    private static readonly Dictionary<string, string> CommandHelp = new(StringComparer.Ordinal)
    {
        ["keygen"] = """
            usage: dcl keygen --out <keyfile> [--allow-unprotected]
              --out                the new key file (exactly 32 random bytes, readable by the current user only)
              --allow-unprotected  accept a file system that cannot restrict the file to its owner (FAT32, exFAT, ...)
            Whoever has the key file can decrypt; without it the data cannot be recovered. Keep a backup.
            """,
        ["encrypt"] = """
            usage: dcl encrypt --key <keyfile> --in <file> --out <file.dcl> [--mode aead|dcl] [--aead aes|chacha]
              --mode aead  standard authenticated encryption only (default, recommended)
              --mode dcl   the EXPERIMENTAL DCL-128 layer inside the same authenticated encryption; adds no security and is slow (below 1 MiB/s)
              --aead aes   AES-256-GCM (default); chacha = ChaCha20-Poly1305
            Input: 0 to 64 MiB. The file name is not stored in the container; the size, mode and algorithm are visible.
            """,
        ["decrypt"] = """
            usage: dcl decrypt --key <keyfile> --in <file.dcl> --out <file> [--allow-unprotected]
              --allow-unprotected  accept a file system that cannot restrict the decrypted file to its owner (FAT32, exFAT, ...)
            The output file appears only after the whole container was authenticated and decrypted. A wrong key and a modified container give the same error (exit 4).
            """,
        ["verify"] = """
            usage: dcl verify --key <keyfile> --in <file.dcl>
            Exit 0 if header and ciphertext are authentic for this key, 4 if not, 3 if the file is not a valid .dcl container.
            """,
        ["inspect"] = """
            usage: dcl inspect --in <file.dcl> [--key <keyfile>]
            Without --key the header fields are shown as UNAUTHENTICATED: anyone could have written them. With --key the container is also verified (exit 4 if that fails).
            """,
        ["profile"] = "usage: dcl profile --out <file.txt>",
        ["platform"] = "usage: dcl platform [--out <file.txt>]",
    };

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

            if (args.Length == 2 && (args[0] == "help" || args[1] is "--help" or "-h"))
            {
                var command = args[0] == "help" ? args[1] : args[0];
                stdout.WriteLine(CommandHelp.TryGetValue(command, out var help) ? help : throw new CliException(Usage, $"unknown command '{command}'"));
                return Ok;
            }

            var probe = isSupported ?? DefaultProbe;
            switch (args[0])
            {
                case "help" or "--help" or "-h":
                    stdout.WriteLine(UsageText);
                    return Ok;
                case "--version":
                    stdout.WriteLine($"dcl {typeof(CliApp).Assembly.GetName().Version?.ToString(3)} (container format {ContainerLimits.FormatVersion}, key schedule {ContainerLimits.KeyScheduleVersion}, generator {ContainerLimits.GeneratorVersion})");
                    return Ok;
                case "keygen":
                    return Keygen(Options.Parse(args, ["--out"], ["--out"], ["--allow-unprotected"]), stdout, stderr);
                case "encrypt":
                    return Encrypt(Options.Parse(args, ["--key", "--in", "--out", "--mode", "--aead"], ["--key", "--in", "--out"]), stdout, stderr, probe, hooks);
                case "decrypt":
                    return Decrypt(Options.Parse(args, ["--key", "--in", "--out"], ["--key", "--in", "--out"], ["--allow-unprotected"]), stdout, stderr, probe, hooks);
                case "verify":
                    return Verify(Options.Parse(args, ["--key", "--in"], ["--key", "--in"]), stdout, stderr, probe);
                case "profile":
                    return Profile(Options.Parse(args, ["--out"], ["--out"]), stdout, stderr, hooks);
                case "inspect":
                    return Inspect(Options.Parse(args, ["--in", "--key"], ["--in"]), stdout, stderr, probe);
                case "platform":
                    return Platform(Options.Parse(args, ["--out"], []), stdout, stderr, hooks);
                default:
                    throw new CliException(Usage, $"unknown command '{args[0]}'; run 'dcl help'");
            }
        }
        catch (CliException ex)
        {
            Say(stderr, "error: " + ex.Message);
            return ex.ExitCode;
        }
        catch (ContainerFormatException ex)
        {
            Say(stderr, $"error: container format rejected: {ex.Reason}");
            return Format;
        }
        catch (DecryptionFailedException)
        {
            Say(stderr, "error: " + DecryptionFailedException.ConstantMessage);
            return AuthFailed;
        }
        catch (PlatformNotSupportedException)
        {
            Say(stderr, "error: the requested AEAD algorithm is not supported on this platform (no fallback)");
            return IoError;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            Say(stderr, $"error: IO failure ({ex.GetType().Name}): {ex.Message}");
            return IoError;
        }
        catch (OutOfMemoryException)
        {
            Say(stderr, "error: not enough memory");
            return IoError;
        }
        catch (Exception ex)
        {
            Say(stderr, $"error: unexpected failure ({ex.GetType().Name})");
            return IoError;
        }
    }

    private static bool DefaultProbe(AeadAlgorithm algorithm) =>
        algorithm == AeadAlgorithm.Aes256Gcm ? AesGcm.IsSupported : ChaCha20Poly1305.IsSupported;

    private static int Keygen(Options o, TextWriter stdout, TextWriter stderr)
    {
        using var guard = CancelGuard.Register();
        if (!KeyFiles.Create(o.Get("--out"), o.Has("--allow-unprotected")))
        {
            Say(stderr, "warning: this file system does not restrict the key file to its owner; anyone with access to it can read the key");
        }

        Say(stdout, "key file created (32 random bytes, contents not shown)");
        return Ok;
    }

    private static int Encrypt(Options o, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool> probe, WriteHooks? hooks)
    {
        var mode = o.GetOrDefault("--mode", "aead") switch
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
        byte[]? container = null;
        using var guard = CancelGuard.Register();
        try
        {
            key = InputFiles.ReadKey(o.Get("--key"), m => Say(stderr, m));
            plaintext = InputFiles.ReadAll(o.Get("--in"), ContainerLimits.MaxPlaintextLength, Usage, "the input exceeds the 64 MiB limit");
            container = DclContainer.Encrypt(key, plaintext, new EncryptionOptions(mode, algorithm));
            Write(output, container, hooks, stderr);
            Say(stdout, $"encrypted {plaintext.Length} bytes into {container.Length} bytes (mode {(byte)mode}, aead {(byte)algorithm})");
            if (mode == DclMode.DclInsideAead)
            {
                Say(stdout, "note: the DCL-128 layer is experimental and adds no security; the protection is the standard AEAD");
            }

            return Ok;
        }
        finally
        {
            Zero(key);
            Zero(plaintext);
            Zero(container);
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
            key = InputFiles.ReadKey(o.Get("--key"), m => Say(stderr, m)); // first: a wrong key file is a usage error whatever the container is
            var container = ReadContainer(o.Get("--in"), probe);
            plaintext = DclContainer.Decrypt(key, container);
            if (OutputWriter.WriteNew(output, plaintext, hooks, ownerOnly: true, o.Has("--allow-unprotected"), out var unprotected) is { } leftover)
            {
                Say(stderr, $"warning: the output is complete, but its second name '{leftover}' could not be removed; delete it");
            }

            if (unprotected)
            {
                Say(stderr, "warning: this file system does not restrict the decrypted file to its owner; anyone with access to it can read it");
            }

            Say(stdout, $"decrypted {plaintext.Length} bytes");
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
        byte[]? key = null;
        try
        {
            key = InputFiles.ReadKey(o.Get("--key"), m => Say(stderr, m));
            var container = ReadContainer(o.Get("--in"), probe);
            if (DclContainer.VerifyAuthentication(key, container))
            {
                Say(stdout, "authentic (tag verified; nothing was decrypted or written)");
                return Ok;
            }

            Say(stderr, "error: " + DecryptionFailedException.ConstantMessage);
            return AuthFailed;
        }
        finally
        {
            Zero(key);
        }
    }

    private static int Profile(Options o, TextWriter stdout, TextWriter stderr, WriteHooks? hooks)
    {
        var output = OutputWriter.RequireFresh(o.Get("--out"));
        var profile = DclContainer.GenerateProfile();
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

        using var guard = CancelGuard.Register();
        Write(output, Encoding.UTF8.GetBytes(sb.ToString()), hooks, stderr);
        Say(stdout, $"profile summary written ({profile.Rounds.Length} rounds, {profile.TransformationCount} transformations)");
        return Ok;
    }

    private static int Inspect(Options o, TextWriter stdout, TextWriter stderr, Func<AeadAlgorithm, bool> probe)
    {
        byte[]? key = null;
        try
        {
            // One read of the file: with --key the header shown is the header that is verified.
            byte[]? container = null;
            ContainerInfo header;
            long length;
            if (o.Has("--key"))
            {
                key = InputFiles.ReadKey(o.Get("--key"), m => Say(stderr, m));
                container = ReadContainer(o.Get("--in"), probe);
                length = container.Length;
                header = DclContainer.ReadHeader(container, length);
            }
            else
            {
                (var head, length) = InputFiles.ReadHead(o.Get("--in"), ContainerLimits.HeaderLength);
                header = DclContainer.ReadHeader(head, length);
            }

            bool? authentic = container is null ? null : DclContainer.VerifyAuthentication(key!, container);
            stdout.WriteLine(authentic == true
                ? "status: AUTHENTICATED (the fields below and the ciphertext are authentic for this key)"
                : "status: UNAUTHENTICATED public metadata (anyone could have written the fields below)");
            stdout.WriteLine($"format: DCL container version {ContainerLimits.FormatVersion}");
            stdout.WriteLine($"mode: {(byte)header.Mode} ({(header.Mode == DclMode.AeadOnly ? "standard AEAD only" : "EXPERIMENTAL DCL-128 layer inside standard AEAD")})");
            stdout.WriteLine($"aead: {(byte)header.Algorithm} ({(header.Algorithm == AeadAlgorithm.Aes256Gcm ? "AES-256-GCM" : "ChaCha20-Poly1305")})");
            stdout.WriteLine($"key_schedule_version: {ContainerLimits.KeyScheduleVersion}");
            stdout.WriteLine($"generator_version: {header.GeneratorVersion}");
            stdout.WriteLine($"salt_hex: {Convert.ToHexStringLower(header.Salt.AsSpan())}");
            stdout.WriteLine($"nonce_hex: {Convert.ToHexStringLower(header.Nonce.AsSpan())}");
            stdout.WriteLine($"seed_hex: {Convert.ToHexStringLower(header.Seed.AsSpan())}");
            stdout.WriteLine($"payload_length: {header.PayloadLength}");
            stdout.WriteLine($"file_length: {length}");
            stdout.WriteLine("not_visible: file name, content (never stored in clear)");
            switch (authentic)
            {
                case null:
                    stdout.WriteLine("authentication: not checked (pass --key to check it)");
                    return Ok;
                case true:
                    stdout.WriteLine("authentication: verified");
                    return Ok;
                default:
                    stdout.WriteLine("authentication: FAILED (wrong key or modified container)");
                    Say(stderr, "error: " + DecryptionFailedException.ConstantMessage);
                    return AuthFailed;
            }
        }
        finally
        {
            Zero(key);
        }
    }

    private static int Platform(Options o, TextWriter stdout, TextWriter stderr, WriteHooks? hooks)
    {
        var text = PlatformReport.Build();
        if (o.Has("--out"))
        {
            using var guard = CancelGuard.Register();
            Write(o.Get("--out"), Encoding.UTF8.GetBytes(text), hooks, stderr);
            Say(stdout, "platform report written");
        }
        else
        {
            stdout.Write(text);
        }

        return Ok;
    }

    private static void Write(string output, ReadOnlySpan<byte> data, WriteHooks? hooks, TextWriter stderr)
    {
        if (OutputWriter.WriteNew(output, data, hooks) is { } leftover)
        {
            Say(stderr, $"warning: the output is complete, but its second name '{leftover}' could not be removed; delete it");
        }
    }

    /// <summary>Writes a status or error line; a closed or full console must not turn a finished operation into a reported failure.</summary>
    private static void Say(TextWriter writer, string line)
    {
        try
        {
            writer.WriteLine(line);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or UnauthorizedAccessException)
        {
            // The exit code carries the result.
        }
    }

    private static byte[] ReadContainer(string path, Func<AeadAlgorithm, bool> probe)
    {
        // The header alone first: a large file that is not a container is rejected with the specified reason and without reading it.
        var (head, length) = InputFiles.ReadHead(path, ContainerLimits.HeaderLength);
        _ = DclContainer.ReadHeader(head, length);
        var container = InputFiles.ReadAll(path, ContainerLimits.MaxContainerLength, Format, "container format rejected: file exceeds the maximum container length");

        // The public structure is judged first (exit 3); only a well-formed container is then checked against the platform (exit 5).
        var header = DclContainer.ReadHeader(container, container.Length);
        if (!probe(header.Algorithm))
        {
            throw new CliException(IoError, "the container's AEAD algorithm is not supported on this platform (no fallback)");
        }

        return container;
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

        public static Options Parse(string[] args, string[] allowed, string[] required, params string[] flags)
        {
            var o = new Options();
            for (var i = 1; i < args.Length; i += 2)
            {
                var name = args[i];
                if (Array.IndexOf(flags, name) >= 0)
                {
                    if (!o._values.TryAdd(name, string.Empty))
                    {
                        throw new CliException(Usage, $"option '{name}' given twice");
                    }

                    i--; // a flag has no value
                    continue;
                }

                if (Array.IndexOf(allowed, name) < 0)
                {
                    throw new CliException(Usage, $"unknown option '{name}'; run 'dcl help {args[0]}'");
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
                    throw new CliException(Usage, $"missing required option '{name}'; run 'dcl help {args[0]}'");
                }
            }

            return o;
        }

        public bool Has(string name) => _values.ContainsKey(name);

        public string Get(string name) => _values[name];

        public string GetOrDefault(string name, string fallback) => _values.TryGetValue(name, out var v) ? v : fallback;
    }
}
