using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using DCL.Cryptography.Encryption;

namespace DclBench;

/// <summary>
/// M10 before/after benchmark. Public API only, so the same file builds against the M09 source (reference) and the M10 source.
/// <c>DclBench --m10 &lt;new.csv&gt; [--max-size BYTES] [--budget SECONDS] [--cli PATH] [--cli-runs N] [--cli-dcl-runs N]</c>.
/// Rows: in-process steady state after a 3 s warm-up (mode 2 and mode 1 with AES-256-GCM; mode 1 with ChaCha20-Poly1305 where supported) (median of repetitions after one untimed warm-up call), the first call of the process (cold), the fixed cost of
/// a 0-byte container, managed bytes allocated by one call (all threads), and optionally whole CLI processes with their peak working set.
/// </summary>
internal static class M10Bench
{
    private static readonly int[] AllSizes = [64 << 10, 1 << 20, 10 << 20, 64 << 20];
    private static readonly List<string> Lines = ["kind,mode,operation,bytes,reps,median_ms,min_ms,max_ms,sd_ms,mib_per_s_median,allocated_bytes"];

    public static int Run(string[] args)
    {
        var csv = args[1];
        if (File.Exists(csv))
        {
            Console.Error.WriteLine("the output exists");
            return 2;
        }

        var maxSize = int.Parse(Arg(args, "--max-size") ?? (64 << 20).ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
        var budget = double.Parse(Arg(args, "--budget") ?? "20", CultureInfo.InvariantCulture);
        var key = RandomNumberGenerator.GetBytes(32);
        var dcl = new EncryptionOptions(DclMode.DclInsideAead, AeadAlgorithm.Aes256Gcm);
        var aead = new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
        Lines.Insert(0, $"# {RuntimeInformation.OSDescription}; {RuntimeInformation.FrameworkDescription}; {RuntimeInformation.ProcessArchitecture}; logical processors {Environment.ProcessorCount}; server GC {System.Runtime.GCSettings.IsServerGC}");

        // Cold: the first call of the process (JIT, type loading), 1 KiB in mode 2.
        var small = RandomNumberGenerator.GetBytes(1024);
        var t0 = Stopwatch.GetTimestamp();
        var firstContainer = DclContainer.Encrypt(key, small, dcl);
        Add("cold_first_call", "2", "encrypt", 1024, [Stopwatch.GetElapsedTime(t0).TotalMilliseconds], 0);
        t0 = Stopwatch.GetTimestamp();
        _ = DclContainer.Decrypt(key, firstContainer);
        Add("cold_first_call", "2", "decrypt", 1024, [Stopwatch.GetElapsedTime(t0).TotalMilliseconds], 0);

        // Warm-up (not recorded): without it the first small-size rows ran partly on unoptimized tier-0 code (M10 finding: 64 KiB mode 2 decryption
        // took 6 ms in a fresh process and 2.2 ms with DOTNET_TieredCompilation=0). About 3 s of mixed calls let tiered compilation finish.
        var warm = RandomNumberGenerator.GetBytes(64 << 10);
        var warmContainers = new[] { DclContainer.Encrypt(key, warm, dcl), DclContainer.Encrypt(key, warm, aead) };
        var w0 = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(w0).TotalSeconds < 3)
        {
            _ = DclContainer.Encrypt(key, warm, dcl);
            _ = DclContainer.Decrypt(key, warmContainers[0]);
            _ = DclContainer.Encrypt(key, warm, aead);
            _ = DclContainer.Decrypt(key, warmContainers[1]);
            _ = DclContainer.Encrypt(key, [], dcl);
        }

        // Fixed cost per container: profile generation, key schedule, pipeline set-up, AEAD on 16 bytes.
        foreach (var (name, options) in new[] { ("2", dcl), ("1", aead) })
        {
            var empty = DclContainer.Encrypt(key, [], options);
            Steady("fixed_cost_0_bytes", name, "encrypt", 0, () => DclContainer.Encrypt(key, [], options), 51);
            Steady("fixed_cost_0_bytes", name, "decrypt", 0, () => DclContainer.Decrypt(key, empty), 51);
        }

        foreach (var size in AllSizes.Where(s => s <= maxSize))
        {
            var plaintext = RandomNumberGenerator.GetBytes(size);
            var modes = new List<(string, EncryptionOptions)> { ("2", dcl), ("1", aead) };
            if (ChaCha20Poly1305.IsSupported)
            {
                modes.Add(("1-chacha20", new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305)));
            }

            foreach (var (name, options) in modes)
            {
                var container = DclContainer.Encrypt(key, plaintext, options);
                if (!DclContainer.Decrypt(key, container).AsSpan().SequenceEqual(plaintext))
                {
                    throw new InvalidOperationException("round trip failed");
                }

                Timed("steady", name, "encrypt", size, () => DclContainer.Encrypt(key, plaintext, options), budget);
                Timed("steady", name, "decrypt", size, () => DclContainer.Decrypt(key, container), budget);
            }
        }

        if (Arg(args, "--cli") is { } cli)
        {
            Processes(cli, int.Parse(Arg(args, "--cli-runs") ?? "3", CultureInfo.InvariantCulture), int.Parse(Arg(args, "--cli-dcl-runs") ?? "3", CultureInfo.InvariantCulture));
        }

        File.WriteAllLines(csv, Lines);
        return 0;
    }

    private static string? Arg(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    /// <summary>One warm-up call, one measured call that also counts allocations, then as many repetitions as fit in the budget (3 to 21; 1 if one call exceeds a third of it).</summary>
    private static void Timed(string kind, string mode, string op, int size, Func<object> action, double budgetSeconds)
    {
        var t = Stopwatch.GetTimestamp();
        _ = action();
        var first = Stopwatch.GetElapsedTime(t).TotalSeconds;
        var reps = first * 3 > budgetSeconds ? 1 : Math.Clamp((int)(budgetSeconds / Math.Max(first, 1e-6)), 3, 21);
        Steady(kind, mode, op, size, action, reps);
    }

    private static void Steady(string kind, string mode, string op, int size, Func<object> action, int reps)
    {
        if (kind == "fixed_cost_0_bytes")
        {
            for (var i = 0; i < 20; i++)
            {
                _ = action();
            }
        }

        var before = GC.GetTotalAllocatedBytes(precise: true);
        _ = action();
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;
        var ms = new double[reps];
        for (var i = 0; i < reps; i++)
        {
            var t = Stopwatch.GetTimestamp();
            _ = action();
            ms[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
        }

        Add(kind, mode, op, size, ms, allocated);
    }

    private static void Add(string kind, string mode, string op, int size, double[] ms, long allocated)
    {
        var sorted = ms.Order().ToArray();
        var median = sorted.Length % 2 == 1 ? sorted[sorted.Length / 2] : (sorted[(sorted.Length / 2) - 1] + sorted[sorted.Length / 2]) / 2;
        var mean = ms.Average();
        var sd = ms.Length > 1 ? Math.Sqrt(ms.Sum(v => (v - mean) * (v - mean)) / (ms.Length - 1)) : 0;
        var speed = size == 0 ? 0 : size / 1048576.0 / (median / 1000);
        var line = string.Create(CultureInfo.InvariantCulture, $"{kind},{mode},{op},{size},{ms.Length},{median:F4},{sorted[0]:F4},{sorted[^1]:F4},{sd:F4},{speed:F3},{allocated}");
        Lines.Add(line);
        Console.WriteLine(line);
    }

    /// <summary>Whole CLI processes for 64 MiB (start-up included): median time and the highest peak working set of 1 ms polls.</summary>
    private static void Processes(string cli, int runs, int dclRuns)
    {
        var dir = Directory.CreateTempSubdirectory("dcl-m10-bench-").FullName; // created by this run; only its own files are deleted
        try
        {
            string P(string n) => Path.Combine(dir, n);
            Exec(cli, ["keygen", "--out", P("k")]);
            var size = 64 << 20;
            File.WriteAllBytes(P("p"), RandomNumberGenerator.GetBytes(size));
            foreach (var mode in new[] { "aead", "dcl" })
            {
                var n = mode == "dcl" ? dclRuns : runs;
                if (n == 0)
                {
                    continue;
                }

                var enc = Enumerable.Range(0, n).Select(i => Exec(cli, ["encrypt", "--key", P("k"), "--in", P("p"), "--out", P($"{mode}{i}.dcl"), "--mode", mode])).ToList();
                var dec = Enumerable.Range(0, n).Select(i => Exec(cli, ["decrypt", "--key", P("k"), "--in", P($"{mode}0.dcl"), "--out", P($"{mode}{i}.out")])).ToList();
                if (!File.ReadAllBytes(P($"{mode}0.out")).AsSpan().SequenceEqual(File.ReadAllBytes(P("p"))))
                {
                    throw new InvalidOperationException("CLI round trip failed");
                }

                foreach (var (op, list) in new[] { ("encrypt", enc), ("decrypt", dec) })
                {
                    var ms = list.Select(r => r.Ms).ToArray();
                    Add("cli_process", mode == "dcl" ? "2" : "1", op, size, ms, list.Max(r => r.Peak)); // allocated_bytes column = peak working set here
                }
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static (double Ms, long Peak) Exec(string cli, string[] args)
    {
        var info = new ProcessStartInfo(cli) { RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        args.ToList().ForEach(info.ArgumentList.Add);
        var t = Stopwatch.GetTimestamp();
        using var p = Process.Start(info)!;
        long peak = 0;
        while (!p.WaitForExit(1))
        {
            try
            {
                p.Refresh();
                peak = Math.Max(peak, p.PeakWorkingSet64);
            }
            catch (InvalidOperationException)
            {
                break;
            }
        }

        p.WaitForExit();
        return p.ExitCode == 0 ? (Stopwatch.GetElapsedTime(t).TotalMilliseconds, peak) : throw new InvalidOperationException(p.StandardError.ReadToEnd());
    }
}
