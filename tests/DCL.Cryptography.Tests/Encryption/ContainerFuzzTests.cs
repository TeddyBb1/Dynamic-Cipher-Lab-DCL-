#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using System.Buffers.Binary;
using System.Text.Json;
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// Parser fuzzing. Budget: the default run is a fixed-seed regression of 300,000 header parses and 20,000 whole containers (a few seconds). The header has no loops,
/// no recursion and no variable-length field, so a structure-aware generator reaches every branch quickly; the longer run (DCL_M08_FUZZ_SECONDS, fresh random seed) and the
/// differential run against the Python reference (DCL_M08_FUZZ_FILE) are executed for the milestone evidence.
/// </summary>
public sealed class ContainerFuzzTests
{
    private static readonly ulong[] Lengths = [0, 1, 15, 16, 17, 32, 255, 67_108_863, 67_108_864, 67_108_865, 67_108_880, 67_108_881, 67_108_896, int.MaxValue, 1UL << 31, uint.MaxValue, 1UL << 32, (1UL << 32) + 16, long.MaxValue, 1UL << 63, ulong.MaxValue - 111, ulong.MaxValue];

    /// <summary>The acceptance rule of the specification written as one predicate, independent of the parser's step order.</summary>
    private static bool IsCanonical(ReadOnlySpan<byte> h, long total)
    {
        if (h.Length < 96 || total < 0)
        {
            return false;
        }

        var p = BinaryPrimitives.ReadUInt64BigEndian(h[88..]);
        var fixedPart = h[7] is 1 or 2 && h[8] == 1 && h[9] == 0 && h[10] == 0;
        var one = h[6] == 1 && h[11] == 0 && p <= 67_108_864 && h[56..88].IndexOfAnyExcept((byte)0) < 0;
        var two = h[6] == 2 && h[11] == 4 && p >= 16 && p <= 67_108_880 && p % 16 == 0;
        return h[..6].SequenceEqual(new byte[] { 0x44, 0x43, 0x4C, 0x43, 0, 1 }) && fixedPart && (one || two) && (UInt128)total == (UInt128)p + 112;
    }

    private static (byte[] Header, long Total) Next(Random random)
    {
        var mode = random.Next(1, 3);
        var h = new byte[96];
        random.NextBytes(h);
        ContainerHeader.Write(h, (DclMode)mode, (AeadAlgorithm)random.Next(1, 3), 0);
        random.NextBytes(h.AsSpan(12, mode == 1 ? 44 : 76));
        var p = random.Next(3) == 0 ? (ulong)random.Next(0, 5000) * (mode == 1 ? 1u : 16u) : Lengths[random.Next(Lengths.Length)];
        BinaryPrimitives.WriteUInt64BigEndian(h.AsSpan(88), p);
        for (var n = random.Next(0, 4); n > 0; n--)
        {
            var at = random.Next(4) == 0 ? random.Next(96) : random.Next(12);
            h[at] = random.Next(3) switch { 0 => (byte)(h[at] ^ (1 << random.Next(8))), 1 => (byte)random.Next(6), _ => (byte)random.Next(256) };
        }

        var total = random.Next(4) != 0 ? unchecked((long)(p + 112)) : random.Next(3) switch { 0 => random.Next(0, 300), 1 => unchecked((long)(p + 112)) + random.Next(-20, 20), _ => random.NextInt64() };
        return (random.Next(20) == 0 ? h[..random.Next(96)] : random.Next(20) == 0 ? [.. h, .. new byte[random.Next(40)]] : h, total);
    }

    private static string Parse(byte[] header, long total)
    {
        try
        {
            var parsed = ContainerHeader.Parse(header, total);
            Assert.InRange(parsed.PayloadLength, 0, ContainerLimits.MaxPayloadLength);
            return "ok";
        }
        catch (ContainerFormatException ex)
        {
            return ex.Reason.ToString(); // any other exception type escapes and fails the test
        }
    }

    private static Dictionary<string, int> FuzzHeaders(Random random, Func<int, bool> more)
    {
        var histogram = new Dictionary<string, int>();
        for (var i = 0; more(i); i++)
        {
            var (header, total) = Next(random);
            var outcome = Parse(header, total);
            Assert.True(IsCanonical(header, total) == (outcome == "ok"), $"{Convert.ToHexString(header)} total {total}: {outcome}");
            histogram[outcome] = histogram.GetValueOrDefault(outcome) + 1;
        }

        return histogram;
    }

    [Fact]
    public void Header_fuzzing_gives_only_the_format_exception_and_agrees_with_an_independent_predicate()
    {
        var histogram = FuzzHeaders(new Random(20261223), i => i < 300_000);
        foreach (var reason in Enum.GetNames<ContainerFormatReason>().Where(n => !n.StartsWith("Policy", StringComparison.Ordinal)).Append("ok"))
        {
            Assert.True(histogram.GetValueOrDefault(reason) >= 1000, $"the generator does not reach {reason} often enough: {histogram.GetValueOrDefault(reason)}");
        }
    }

    [Fact]
    public void A_rejected_header_allocates_almost_nothing()
    {
        var container = new byte[200];
        ContainerHeader.Write(container.AsSpan(0, 96), DclMode.AeadOnly, AeadAlgorithm.Aes256Gcm, ContainerLimits.MaxPlaintextLength); // claims 64 MiB in a 200-byte file
        _ = Outcome(() => DclContainer.Decrypt(MasterKey, container));
        var before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Equal("format:TotalLength", Outcome(() => DclContainer.Decrypt(MasterKey, container)));
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 64 * 1024);
    }

    [Fact]
    public void Whole_container_fuzzing_never_returns_a_plaintext_that_was_not_sealed_and_never_throws_anything_else()
    {
        var random = new Random(8);
        var originals = new[] { DclMode.AeadOnly, DclMode.DclInsideAead }.Select(m => DclContainer.Encrypt(MasterKey, Rule(70), new EncryptionOptions(m))).ToArray();
        int failed = 0, format = 0;
        for (var i = 0; i < 20_000; i++)
        {
            var original = originals[i & 1];
            var c = original.ToList();
            for (var n = random.Next(1, 5); n > 0; n--)
            {
                var at = random.Next(c.Count);
                switch (random.Next(6))
                {
                    case 0: c.RemoveRange(at, random.Next(1, Math.Min(40, c.Count - at) + 1)); break;
                    case 1: c.InsertRange(at, new byte[random.Next(1, 40)]); break;
                    default: c[at] ^= (byte)random.Next(1, 256); break;
                }

                if (c.Count == 0)
                {
                    break;
                }
            }

            var mutated = c.ToArray();
            if (mutated.AsSpan().SequenceEqual(original))
            {
                continue;
            }

            var outcome = Outcome(() => DclContainer.Decrypt(MasterKey, mutated)); // "ok", "failed" or "format:..."; any other exception fails the test
            Assert.NotEqual("ok", outcome);
            _ = outcome == "failed" ? failed++ : format++;
        }

        Assert.True(failed > 2000 && format > 2000, $"unbalanced: failed {failed}, format {format}");
    }

    [Fact]
    public void Long_fuzz_run_with_a_fresh_seed()
    {
        var seconds = Environment.GetEnvironmentVariable("DCL_M08_FUZZ_SECONDS");
        Assert.SkipWhen(string.IsNullOrEmpty(seconds), "Set DCL_M08_FUZZ_SECONDS to run the long parser fuzzing.");
        var limit = TimeSpan.FromSeconds(int.Parse(seconds!, System.Globalization.CultureInfo.InvariantCulture));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var workers = Enumerable.Range(0, 4).Select(_ => System.Security.Cryptography.RandomNumberGenerator.GetInt32(int.MaxValue)).ToArray();
        var results = new Dictionary<string, int>[workers.Length];
        Parallel.For(0, workers.Length, w => results[w] = FuzzHeaders(new Random(workers[w]), i => (i & 1023) != 0 || watch.Elapsed < limit));
        var lines = workers.Select((s, w) => $"seed {s}: {results[w].Values.Sum(v => (long)v)} cases; " + string.Join(", ", results[w].OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}={p.Value}")));
        var report = $"header parser fuzzing, {limit.TotalSeconds:F0} s, {workers.Length} threads, 0 unexpected exceptions, 0 disagreements with the predicate\n" + string.Join('\n', lines) + "\n";
        File.WriteAllText(Environment.GetEnvironmentVariable("DCL_M08_FUZZ_REPORT") ?? Path.Combine(Path.GetTempPath(), "dcl-m08-fuzz.txt"), report);
    }

    [Fact]
    public void Differential_corpus_of_the_Python_reference_gives_identical_reasons()
    {
        var file = Environment.GetEnvironmentVariable("DCL_M08_FUZZ_FILE");
        Assert.SkipWhen(string.IsNullOrEmpty(file), "Set DCL_M08_FUZZ_FILE to a corpus of dcl_container_reference.py --fuzz-cases.");
        var cases = 0;
        foreach (var line in File.ReadLines(file!))
        {
            using var json = JsonDocument.Parse(line);
            var header = Convert.FromHexString(json.RootElement.GetProperty("h").GetString()!);
            var total = json.RootElement.GetProperty("t").GetInt64();
            Assert.True(json.RootElement.GetProperty("r").GetString() == Parse(header, total), line);
            cases++;
        }

        Assert.True(cases >= 100_000, $"only {cases} cases");
    }
}
