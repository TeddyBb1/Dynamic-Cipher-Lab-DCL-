using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using DCL.Cryptography.Encryption;
using Container = DCL.Cryptography.Encryption.DclContainer; // for the M07 baseline: DclEnvelope

namespace DclBench;

/// <summary>
/// M08: <c>DclBench --compare [cli]</c>. The same file, with the alias above changed, is compiled against the M07 sources (git archive 69e100b), so both versions are measured by the same code.
/// Medians of byte[] to byte[] calls after warm-up; with a CLI path also whole processes. About one minute.
/// </summary>
internal static class Comparison
{
    public static int Run(string? cli)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Console.WriteLine("mode;operation;plaintext_bytes;reps;median_ms;min_ms;max_ms;MiB_per_s;allocated_bytes");
        foreach (var (mode, sizes) in new[] { (DclMode.AeadOnly, new[] { 0, 1024, 1 << 20, 16 << 20, 64 << 20 }), (DclMode.DclInsideAead, new[] { 0, 1024, 64 << 10, 1 << 20 }) })
        {
            foreach (var size in sizes)
            {
                var options = new EncryptionOptions(mode, AeadAlgorithm.Aes256Gcm);
                var plaintext = RandomNumberGenerator.GetBytes(size);
                var container = Container.Encrypt(key, plaintext, options);
                var reps = mode == DclMode.AeadOnly ? (size <= 1024 ? 2001 : 31) : (size <= 1024 ? 201 : size <= 65536 ? 15 : 5);
                Row($"{(int)mode};encrypt", size, reps, () => Container.Encrypt(key, plaintext, options));
                Row($"{(int)mode};decrypt", size, reps, () => Container.Decrypt(key, container));
                if (mode == DclMode.AeadOnly)
                {
                    Row($"{(int)mode};verify", size, reps, () => Container.VerifyAuthentication(key, container));
                }
            }
        }
#if !M07
        var header = Container.Encrypt(key, new byte[1000], EncryptionOptions.Default)[..ContainerLimits.HeaderLength];
        const int Loops = 1_000_000;
        var samples = new double[7];
        for (var s = 0; s < samples.Length; s++)
        {
            var t = Stopwatch.GetTimestamp();
            for (var i = 0; i < Loops; i++)
            {
                _ = Container.ReadHeader(header, 1112);
            }

            samples[s] = Stopwatch.GetElapsedTime(t).TotalNanoseconds / Loops;
        }

        Array.Sort(samples);
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"# header parse and copy of the public fields (ReadHeader): median {samples[3]:F0} ns"));
#endif
        if (cli is not null)
        {
            Processes(cli);
        }

        return 0;
    }

    private static void Row(string name, int size, int reps, Func<object> action)
    {
        for (var i = 0; i < Math.Min(reps, 200); i++)
        {
            _ = action();
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        _ = action();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        var ms = new double[reps];
        for (var i = 0; i < reps; i++)
        {
            var t = Stopwatch.GetTimestamp();
            _ = action();
            ms[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
        }

        Array.Sort(ms);
        var speed = size == 0 ? 0 : size / 1048576.0 / (ms[reps / 2] / 1000);
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{name};{size};{reps};{ms[reps / 2]:F4};{ms[0]:F4};{ms[^1]:F4};{speed:F2};{allocated}"));
    }

    private static void Processes(string cli)
    {
        var dir = Directory.CreateTempSubdirectory("dcl-bench-").FullName;
        string P(string n) => Path.Combine(dir, n);
        Console.WriteLine("# whole CLI process (start-up included), 5 runs: operation;plaintext_bytes;median_ms;peak_working_set_MiB (highest of 1 ms polls)");
        Exec(cli, ["keygen", "--out", P("k")]);
        foreach (var size in new[] { 0, 10 << 20, 64 << 20 })
        {
            File.WriteAllBytes(P("p" + size), RandomNumberGenerator.GetBytes(size));
            foreach (var op in new[] { "encrypt", "decrypt" })
            {
                var runs = Enumerable.Range(0, 5).Select(i => Exec(cli, [op, "--key", P("k"), "--in", op == "encrypt" ? P("p" + size) : P($"encrypt{size}-0"), "--out", P($"{op}{size}-{i}")])).ToList();
                Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{op};{size};{runs.Select(r => r.Ms).Order().ElementAt(2):F0};{runs.Max(r => r.Peak) / 1048576.0:F0}"));
            }
        }

        Directory.Delete(dir, recursive: true);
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
                break; // it ended between the two calls
            }
        }

        p.WaitForExit();
        return p.ExitCode == 0 ? (Stopwatch.GetElapsedTime(t).TotalMilliseconds, peak) : throw new InvalidOperationException(p.StandardError.ReadToEnd());
    }
}
