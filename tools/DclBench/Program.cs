using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Encryption;
using DCL.Cryptography.Transformations;

namespace DclBench;

internal sealed record Row(string Section, string Operation, int SizeBytes, int Reps, double MedianMs, double MinMs, double MaxMs, double MibPerSecond, long AllocBytes, long PeakWsDelta, string Note);

internal static class Program
{
    private static readonly int[] Sizes = [1024, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024];
    private static readonly List<Row> Rows = [];
    private static readonly byte[] Key = RandomNumberGenerator.GetBytes(32);

    private static int Main(string[] args)
    {
#if DEBUG
        Console.Error.WriteLine("DclBench must be run in Release (dotnet run -c Release). Refusing to measure a Debug build.");
        return 2;
#else
        if (args.Length > 1 && args[0] == "--m10")
        {
            return M10Bench.Run(args);
        }

        if (args.Length > 1 && args[0] == "--profile")
        {
            return Profiling.Run(args[1]);
        }

        if (args.Length > 0 && args[0] == "--compare")
        {
            return Comparison.Run(args.Length > 1 ? args[1] : null);
        }

        var csv = Arg(args, "--csv");
        var md = Arg(args, "--md");
        var cores = Arg(args, "--physical-cores") ?? "unknown";
        if (csv is null || md is null || File.Exists(csv) || File.Exists(md))
        {
            Console.Error.WriteLine("usage: DclBench --csv <new.csv> --md <new.md> [--physical-cores N] [--quick]  (outputs must not exist)");
            return 2;
        }

        var quick = args.Contains("--quick");
        var sizes = quick ? Sizes[..2] : Sizes;
        var cpu = CpuName();
        Console.WriteLine($"CPU: {cpu}; logical {Environment.ProcessorCount}; {RuntimeInformation.OSDescription}; {RuntimeInformation.FrameworkDescription}");

        // (1) profile generation
        Add("profile_generation", "CipherProfileGeneratorV4.GenerateFresh (via DclContainer.GenerateProfile)", 0, Measure(() => DclContainer.GenerateProfile(), 21), "per profile");

        // (2) fixed cost of a 0-byte container, public API only
        foreach (var (mode, aead) in Configs())
        {
            var options = new EncryptionOptions(mode, aead);
            var env0 = DclContainer.Encrypt(Key, ReadOnlySpan<byte>.Empty, options);
            Add("fixed_cost_0_bytes", $"encrypt {Label(mode, aead)}", 0, Measure(() => DclContainer.Encrypt(Key, ReadOnlySpan<byte>.Empty, options), 51), "0-byte plaintext");
            Add("fixed_cost_0_bytes", $"decrypt {Label(mode, aead)}", 0, Measure(() => DclContainer.Decrypt(Key, env0), 51), "0-byte plaintext");
        }

        foreach (var size in sizes)
        {
            Console.WriteLine($"size {size}");
            var plaintext = RandomNumberGenerator.GetBytes(size);
            var reps = size <= 64 * 1024 ? 21 : 7;

            // (7) memory: one measured call per operation, before the timing loops of this size
            foreach (var (mode, aead) in Configs().Where(c => c.Aead == AeadAlgorithm.Aes256Gcm))
            {
                var options = new EncryptionOptions(mode, aead);
                var env = DclContainer.Encrypt(Key, plaintext, options);
                Add("memory", $"encrypt {Label(mode, aead)}", size, MemoryOf(() => DclContainer.Encrypt(Key, plaintext, options)), "one call after warm-up");
                Add("memory", $"decrypt {Label(mode, aead)}", size, MemoryOf(() => DclContainer.Decrypt(Key, env)), "one call after warm-up");
            }

            // (3) DCL-128 CBC transform over the public pipeline
            var profile = DclContainer.GenerateProfile();
            var keyCount = profile.Rounds.Sum(r => r.Transformations.Count(t => t.Type == TransformationType.XorRoundKey));
            using var pipeline = ExperimentalTransformationPipeline.Create(profile, RandomNumberGenerator.GetBytes(keyCount * 16));
            var buffer = (byte[])plaintext.Clone();
            if (size % 16 != 0)
            {
                throw new InvalidOperationException("sizes are multiples of 16");
            }

            var iv = RandomNumberGenerator.GetBytes(16);
            Add("cbc_transform", "DCL-128 CBC forward (bench-local CBC loop over the public pipeline)", size, Measure(() => CbcForward(pipeline, iv, buffer), reps), "40 transformations per block; no padding, no AEAD");
            var cipher = (byte[])buffer.Clone();
            Add("cbc_transform", "DCL-128 CBC inverse (bench-local CBC loop over the public pipeline)", size, Measure(() => CbcInverse(pipeline, iv, cipher, buffer), reps), "40 transformations per block; no padding, no AEAD");

            // (4) and (5) AEAD alone and DCL + AEAD through the public facade
            foreach (var (mode, aead) in Configs())
            {
                var options = new EncryptionOptions(mode, aead);
                var env = DclContainer.Encrypt(Key, plaintext, options);
                if (!DclContainer.Decrypt(Key, env).AsSpan().SequenceEqual(plaintext))
                {
                    throw new InvalidOperationException("round trip failed");
                }

                var section = mode == DclMode.AeadOnly ? "aead_only" : "dcl_plus_aead";
                Add(section, $"encrypt {Label(mode, aead)}", size, Measure(() => DclContainer.Encrypt(Key, plaintext, options), reps), "DclContainer.Encrypt, byte[] to byte[]");
                Add(section, $"decrypt {Label(mode, aead)}", size, Measure(() => DclContainer.Decrypt(Key, env), reps), "DclContainer.Decrypt, byte[] to byte[]");
            }

            // (6) end-to-end byte[] to byte[] with the experimental mode 2 and with the default mode 1 (AES-256-GCM): encrypt then decrypt, throughput per direction pair
            var defaults = new EncryptionOptions(DclMode.DclInsideAead);
            Add("end_to_end", "encrypt+decrypt mode2 aes256gcm", size, Measure(() => DclContainer.Decrypt(Key, DclContainer.Encrypt(Key, plaintext, defaults)), reps), "MiB/s counts plaintext bytes once per direction pair");
            var aeadOnly = new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm);
            Add("end_to_end", "encrypt+decrypt mode1 aes256gcm", size, Measure(() => DclContainer.Decrypt(Key, DclContainer.Encrypt(Key, plaintext, aeadOnly)), reps), "MiB/s counts plaintext bytes once per direction pair");
        }

        File.WriteAllText(csv, ToCsv(), new UTF8Encoding(false));
        File.WriteAllText(md, ToMarkdown(cpu, cores, sizes), new UTF8Encoding(false));
        Console.WriteLine("done");
        return 0;
#endif
    }

    private static string? Arg(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    private static IEnumerable<(DclMode Mode, AeadAlgorithm Aead)> Configs()
    {
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            yield return (mode, AeadAlgorithm.Aes256Gcm);
            if (ChaCha20Poly1305.IsSupported)
            {
                yield return (mode, AeadAlgorithm.ChaCha20Poly1305);
            }
        }
    }

    private static string Label(DclMode mode, AeadAlgorithm aead) =>
        (mode == DclMode.AeadOnly ? "mode1(AEAD only) " : "mode2(DCL+AEAD) ") + (aead == AeadAlgorithm.Aes256Gcm ? "AES-256-GCM" : "ChaCha20-Poly1305");

    private static void CbcForward(ExperimentalTransformationPipeline pipeline, byte[] iv, byte[] data)
    {
        Span<byte> chain = stackalloc byte[16];
        iv.CopyTo(chain);
        for (var offset = 0; offset < data.Length; offset += 16)
        {
            var block = data.AsSpan(offset, 16);
            for (var i = 0; i < 16; i++)
            {
                block[i] ^= chain[i];
            }

            pipeline.Forward(block);
            block.CopyTo(chain);
        }
    }

    private static void CbcInverse(ExperimentalTransformationPipeline pipeline, byte[] iv, byte[] cipher, byte[] output)
    {
        Span<byte> previous = stackalloc byte[16];
        iv.CopyTo(previous);
        for (var offset = 0; offset < cipher.Length; offset += 16)
        {
            var block = output.AsSpan(offset, 16);
            cipher.AsSpan(offset, 16).CopyTo(block);
            pipeline.Inverse(block);
            for (var i = 0; i < 16; i++)
            {
                block[i] ^= previous[i];
            }

            cipher.AsSpan(offset, 16).CopyTo(previous);
        }
    }

    private static (int Reps, double Median, double Min, double Max) Measure(Action op, int reps)
    {
        op(); // warm-up (JIT, tiered compilation, caches); a second one for the short operations
        if (reps > 7)
        {
            op();
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        var times = new double[reps];
        for (var i = 0; i < reps; i++)
        {
            var start = Stopwatch.GetTimestamp();
            op();
            times[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }

        Array.Sort(times);
        var median = reps % 2 == 1 ? times[reps / 2] : (times[(reps / 2) - 1] + times[reps / 2]) / 2;
        return (reps, median, times[0], times[^1]);
    }

    private static (long Alloc, long PeakDelta) MemoryOf(Action op)
    {
        op(); // warm-up
        GC.Collect();
        GC.WaitForPendingFinalizers();
        using var process = Process.GetCurrentProcess();
        process.Refresh();
        var peakBefore = process.PeakWorkingSet64;
        var allocBefore = GC.GetAllocatedBytesForCurrentThread();
        op();
        var alloc = GC.GetAllocatedBytesForCurrentThread() - allocBefore;
        process.Refresh();
        return (alloc, process.PeakWorkingSet64 - peakBefore);
    }

    private static void Add(string section, string operation, int size, (int Reps, double Median, double Min, double Max) m, string note)
    {
        var mib = size == 0 ? double.NaN : (size / 1048576.0) / (m.Median / 1000.0);
        Rows.Add(new Row(section, operation, size, m.Reps, m.Median, m.Min, m.Max, mib, -1, -1, note));
        Console.WriteLine($"  {section,-20} {operation,-75} median {m.Median,10:F4} ms");
    }

    private static void Add(string section, string operation, int size, (long Alloc, long PeakDelta) mem, string note) =>
        Rows.Add(new Row(section, operation, size, 1, double.NaN, double.NaN, double.NaN, double.NaN, mem.Alloc, mem.PeakDelta, note));

    private static string F(double v, string format = "F4") => double.IsNaN(v) ? string.Empty : v.ToString(format, CultureInfo.InvariantCulture);

    private static string ToCsv()
    {
        var sb = new StringBuilder("section,operation,size_bytes,reps,median_ms,min_ms,max_ms,mib_per_s_median,alloc_bytes_per_op,peak_working_set_delta_bytes,note\n");
        foreach (var r in Rows)
        {
            sb.Append(CultureInfo.InvariantCulture, $"{r.Section},\"{r.Operation}\",{r.SizeBytes},{r.Reps},{F(r.MedianMs, "F6")},{F(r.MinMs, "F6")},{F(r.MaxMs, "F6")},{F(r.MibPerSecond, "F4")},{(r.AllocBytes < 0 ? string.Empty : r.AllocBytes.ToString(CultureInfo.InvariantCulture))},{(r.AllocBytes < 0 ? string.Empty : r.PeakWsDelta.ToString(CultureInfo.InvariantCulture))},\"{r.Note}\"\n");
        }

        return sb.ToString();
    }

    private static Row? Find(string section, string operation, int size) => Rows.FirstOrDefault(r => r.Section == section && r.Operation == operation && r.SizeBytes == size);

    private static string SizeLabel(int size) => size switch { 0 => "0 B", 1024 => "1 KiB", 65536 => "64 KiB", 1048576 => "1 MiB", 10485760 => "10 MiB", _ => size.ToString(CultureInfo.InvariantCulture) };

    private static string Cell(Row? r) => r is null ? "n/a" : $"{F(r.MedianMs, "F3")} ({F(r.MinMs, "F3")}-{F(r.MaxMs, "F3")}); {F(r.MibPerSecond, "F2")} MiB/s";

    private static string ToMarkdown(string cpu, string cores, int[] sizes)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# M07 performance results (DCL container, provisional)");
        sb.AppendLine();
        sb.AppendLine("All numbers below are produced by `tools/DclBench` (Release, single thread) and are copied verbatim from `docs/crypto/data/m07_performance_raw.csv`. Cells show `median (min-max) ms; MiB/s of the median`.");
        sb.AppendLine();
        sb.AppendLine("## Statement on cost versus security");
        sb.AppendLine();
        sb.AppendLine("The extra computation of the experimental DCL-128 inner layer (mode 2) is a cost, not a security gain. The standard AEAD (AES-256-GCM or ChaCha20-Poly1305) alone provides all confidentiality and integrity guarantees of the container (SECURITY_MODEL.md, AEAD_SPECIFICATION.md). A slower mode 2 must not be read as stronger; no security claim is derived from any timing in this document.");
        sb.AppendLine();
        sb.AppendLine("## Machine");
        sb.AppendLine();
        sb.AppendLine("| Item | Value |");
        sb.AppendLine("|---|---|");
        sb.AppendLine($"| CPU | {cpu} |");
        sb.AppendLine($"| Physical cores | {cores} |");
        sb.AppendLine($"| Logical processors | {Environment.ProcessorCount} |");
        sb.AppendLine($"| OS | {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture}) |");
        sb.AppendLine($"| Runtime | {RuntimeInformation.FrameworkDescription} |");
        sb.AppendLine("| Build | Release (a Debug build refuses to run) |");
        sb.AppendLine("| Threads | single (the library and the benchmark are sequential) |");
        sb.AppendLine($"| AesGcm / ChaCha20Poly1305 supported | {AesGcm.IsSupported} / {ChaCha20Poly1305.IsSupported} |");
        sb.AppendLine($"| Hardware AES (x86 AES-NI / Arm AES) | {System.Runtime.Intrinsics.X86.Aes.IsSupported} / {System.Runtime.Intrinsics.Arm.Aes.IsSupported} |");
        sb.AppendLine($"| Run date (UTC) | {DateTime.UtcNow:yyyy-MM-dd HH:mm} |");
        sb.AppendLine();

        sb.AppendLine("## Method");
        sb.AppendLine();
        sb.AppendLine("- Timer: `Stopwatch.GetTimestamp`; warm-up calls (two before the 21-repetition operations, one before the 7-repetition ones), a forced `GC.Collect()`, then 21 repetitions for 0 B to 64 KiB operations and 7 repetitions for 1 MiB and 10 MiB. Median, minimum and maximum are reported; MiB/s is `size / median`.");
        sb.AppendLine("- Every measured operation is a whole call on `byte[]` input and output through the public `DclContainer` facade (plaintext random, key random, fresh salt, nonce and profile seed in every call). Nothing internal is called and `InternalsVisibleTo` is not changed.");
        sb.AppendLine("- Key derivation is not isolated by a hook (it is internal). It is measured through the public facade as the fixed cost of a 0-byte container: mode 2 minus mode 1, minus one profile generation. That remainder also contains one 16-byte block and the pipeline construction, so it is an upper estimate of the derivation (K_A is derived in both modes, K_T, 8 round keys and the IV only in mode 2).");
        sb.AppendLine("- The CBC transform rows run a bench-local CBC loop (same chaining as `DclCbcEngine`: XOR with the chain, `pipeline.Forward`; the inverse is `pipeline.Inverse` then XOR) over the public `ExperimentalTransformationPipeline` with a freshly generated profile and random subkeys: transform only, no padding, no AEAD.");
        sb.AppendLine("- Memory: for each size, one call after a warm-up is wrapped by `GC.GetAllocatedBytesForCurrentThread` (managed bytes allocated by this thread, including the output array and the pooled scratch the first time the pool grows) and by the delta of `Process.PeakWorkingSet64`. The peak working set is monotonic over the process life and sizes run in ascending order, so a delta of 0 only means that an earlier, larger-or-equal footprint already set the peak.");
        sb.AppendLine();

        sb.AppendLine("## 1. Profile generation (CipherProfileGeneratorV4.GenerateFresh)");
        sb.AppendLine();
        sb.AppendLine("| Operation | Result |");
        sb.AppendLine("|---|---|");
        var pg = Rows.First(r => r.Section == "profile_generation");
        sb.AppendLine($"| per profile ({pg.Reps} repetitions) | {F(pg.MedianMs, "F3")} ({F(pg.MinMs, "F3")}-{F(pg.MaxMs, "F3")}) ms |");
        sb.AppendLine();

        sb.AppendLine("## 2. Fixed cost of a 0-byte container and key derivation estimate");
        sb.AppendLine();
        sb.AppendLine("| Operation | median (min-max) ms, 51 repetitions |");
        sb.AppendLine("|---|---|");
        foreach (var r in Rows.Where(r => r.Section == "fixed_cost_0_bytes"))
        {
            sb.AppendLine($"| {r.Operation} | {F(r.MedianMs, "F4")} ({F(r.MinMs, "F4")}-{F(r.MaxMs, "F4")}) |");
        }

        sb.AppendLine();
        sb.AppendLine("| Direction | AEAD | mode 2 - mode 1 (ms) | minus profile generation (ms) = derivation + pipeline construction + 1 block (estimate) |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var aead in new[] { "AES-256-GCM", "ChaCha20-Poly1305" })
        {
            foreach (var dir in new[] { "encrypt", "decrypt" })
            {
                var m1 = Find("fixed_cost_0_bytes", $"{dir} mode1(AEAD only) {aead}", 0);
                var m2 = Find("fixed_cost_0_bytes", $"{dir} mode2(DCL+AEAD) {aead}", 0);
                if (m1 is null || m2 is null)
                {
                    continue;
                }

                var diff = m2.MedianMs - m1.MedianMs;
                sb.AppendLine($"| {dir} | {aead} | {F(diff, "F4")} | {F(diff - pg.MedianMs, "F4")} |");
            }
        }

        sb.AppendLine();
        sb.AppendLine("A value near or below zero in the last column means the derivation is below the noise of the median difference; the profile generation dominates the fixed cost of mode 2.");
        sb.AppendLine();

        sb.AppendLine("## 3. DCL-128 CBC transform alone");
        sb.AppendLine();
        sb.AppendLine("| Size | forward | inverse |");
        sb.AppendLine("|---|---|---|");
        foreach (var s in sizes)
        {
            sb.AppendLine($"| {SizeLabel(s)} | {Cell(Rows.FirstOrDefault(r => r.Section == "cbc_transform" && r.Operation.Contains("forward", StringComparison.Ordinal) && r.SizeBytes == s))} | {Cell(Rows.FirstOrDefault(r => r.Section == "cbc_transform" && r.Operation.Contains("inverse", StringComparison.Ordinal) && r.SizeBytes == s))} |");
        }

        sb.AppendLine();
        foreach (var (section, title) in new[] { ("aead_only", "4. AEAD alone (mode 1)"), ("dcl_plus_aead", "5. DCL-128 inside AEAD (mode 2)") })
        {
            sb.AppendLine($"## {title}");
            sb.AppendLine();
            sb.AppendLine("| Size | AES-256-GCM encrypt | AES-256-GCM decrypt | ChaCha20-Poly1305 encrypt | ChaCha20-Poly1305 decrypt |");
            sb.AppendLine("|---|---|---|---|---|");
            var m = section == "aead_only" ? "mode1(AEAD only)" : "mode2(DCL+AEAD)";
            foreach (var s in sizes)
            {
                sb.AppendLine($"| {SizeLabel(s)} | {Cell(Find(section, $"encrypt {m} AES-256-GCM", s))} | {Cell(Find(section, $"decrypt {m} AES-256-GCM", s))} | {Cell(Find(section, $"encrypt {m} ChaCha20-Poly1305", s))} | {Cell(Find(section, $"decrypt {m} ChaCha20-Poly1305", s))} |");
            }

            sb.AppendLine();
        }

        sb.AppendLine("## 6. End to end, byte[] to byte[] (encrypt then decrypt)");
        sb.AppendLine();
        sb.AppendLine("| Size | mode 2 + AES-256-GCM (CLI defaults) | mode 1 + AES-256-GCM |");
        sb.AppendLine("|---|---|---|");
        foreach (var s in sizes)
        {
            sb.AppendLine($"| {SizeLabel(s)} | {Cell(Find("end_to_end", "encrypt+decrypt mode2 aes256gcm (CLI defaults)", s))} | {Cell(Find("end_to_end", "encrypt+decrypt mode1 aes256gcm", s))} |");
        }

        sb.AppendLine();
        sb.AppendLine("MiB/s in this table is plaintext size divided by the time of one encrypt plus one decrypt.");
        sb.AppendLine();

        sb.AppendLine("## 7. Memory (AES-256-GCM)");
        sb.AppendLine();
        sb.AppendLine("| Size | Operation | Managed bytes allocated by the thread | PeakWorkingSet64 delta (bytes) |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var r in Rows.Where(r => r.Section == "memory"))
        {
            sb.AppendLine($"| {SizeLabel(r.SizeBytes)} | {r.Operation} | {r.AllocBytes.ToString(CultureInfo.InvariantCulture)} | {r.PeakWsDelta.ToString(CultureInfo.InvariantCulture)} |");
        }

        sb.AppendLine();
        sb.AppendLine("## 8. AEAD alone versus DCL-128 inside AEAD");
        sb.AppendLine();
        sb.AppendLine("Ratio is median(mode 2) / median(mode 1); overhead is the absolute difference of the medians. Both are cost figures only.");
        sb.AppendLine();
        sb.AppendLine("| Size | AEAD | Direction | mode 1 median (ms) | mode 2 median (ms) | ratio | absolute overhead (ms) |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var s in sizes)
        {
            foreach (var aead in new[] { "AES-256-GCM", "ChaCha20-Poly1305" })
            {
                foreach (var dir in new[] { "encrypt", "decrypt" })
                {
                    var a = Find("aead_only", $"{dir} mode1(AEAD only) {aead}", s);
                    var d = Find("dcl_plus_aead", $"{dir} mode2(DCL+AEAD) {aead}", s);
                    if (a is null || d is null)
                    {
                        continue;
                    }

                    sb.AppendLine($"| {SizeLabel(s)} | {aead} | {dir} | {F(a.MedianMs, "F3")} | {F(d.MedianMs, "F3")} | {F(d.MedianMs / a.MedianMs, "F1")}x | {F(d.MedianMs - a.MedianMs, "F3")} |");
                }
            }
        }

        sb.AppendLine();
        sb.AppendLine("## Limits of this measurement");
        sb.AppendLine();
        sb.AppendLine("- One machine, one run, one process; no isolation of the CPU, no fixed frequency, background load not controlled. Treat differences below roughly 10 percent of a median as noise (compare min and max).");
        sb.AppendLine("- Allocation counts cover the calling thread only. The working-set delta is coarse (OS page granularity, monotonic peak) and is not a precise per-call memory cost.");
        sb.AppendLine("- File and disk IO of the CLI are not included; the figures are `byte[]` to `byte[]`.");
        sb.AppendLine("- The key-derivation figure is an upper estimate obtained by subtraction through the public API, not a direct measurement of the HKDF calls.");
        sb.AppendLine("- Throughput of the DCL layer depends on the generated profile (the 40 transformations differ between profiles); each size used its own fresh profile, so run-to-run variation also contains profile variation.");
        sb.AppendLine("- Nothing here measures security. A slower or faster path says nothing about strength.");
        return sb.ToString();
    }

    private static string CpuName()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
                if (key?.GetValue("ProcessorNameString") is string name)
                {
                    return name.Trim();
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                // fall through
            }
        }

        return "unknown";
    }
}
