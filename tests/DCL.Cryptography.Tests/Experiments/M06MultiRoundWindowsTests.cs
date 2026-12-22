using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.Analysis;
using DCL.Cryptography.Domain;
using DCL.Cryptography.Generation;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// M06 multi-round byte-support minima for every window of R rounds (R = 2..8), differential direction and linear direction (dual layers in reverse order), computed by the C# analyzer
/// (a different algorithm from the Python numpy dynamic program tools/research/m06_byte_support_oracle.py). Research, not part of the default suite.
/// Reproduce: <c>$env:DCL_RUN_M06_WINDOWS=1; $env:DCL_M06_OUT='docs/crypto/data'; dotnet test -c Release --filter-class "*M06MultiRoundWindowsTests"</c>.
/// Output: m06_multiround_windows_cs.csv with the same columns as m06_multiround_windows.csv (Python), for the first <see cref="StudyCount"/> study seeds and <see cref="HoldoutCount"/> M06 holdout seeds.
/// </summary>
public sealed class M06MultiRoundWindowsTests
{
    private const int StudyCount = 10;
    private const int HoldoutCount = 6;
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static byte[] Derive(string label, int index)
    {
        var data = new byte[label.Length + 4];
        Encoding.ASCII.GetBytes(label, data);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(label.Length), (uint)index);
        return SHA256.HashData(data);
    }

    private static byte[] Invert(byte[] p)
    {
        var q = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            q[p[i]] = (byte)i;
        }

        return q;
    }

    [Fact]
    public void Windows_of_V4_profiles_in_both_directions()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("DCL_RUN_M06_WINDOWS") == "1", "Set DCL_RUN_M06_WINDOWS=1 to run the M06 multi-round window experiment.");
        var dir = Environment.GetEnvironmentVariable("DCL_M06_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m06");
        Directory.CreateDirectory(dir);
        var rows = new ConcurrentBag<(string Dataset, int Index, string Direction, int Start, int Rounds, string Line)>();
        var jobs = Enumerable.Range(0, StudyCount).Select(i => ("study", "DCL-M03-study-v1", i))
            .Concat(Enumerable.Range(0, HoldoutCount).Select(i => ("holdout_m06", "DCL-M06-holdout-v1", i))).ToArray();
        Parallel.ForEach(jobs, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount - 1) }, job =>
        {
            var seed = Derive(job.Item2, job.i);
            var profile = CipherProfileGeneratorV4.Generate(seed);
            var layers = profile.Rounds.Select(r => ByteLayer.FromRound(r) ?? throw new InvalidOperationException("not byte aligned")).ToArray();
            for (var rounds = 2; rounds <= 8; rounds++)
            {
                for (var start = 0; start + rounds <= 8; start++)
                {
                    var window = layers.Skip(start).Take(rounds - 1).ToArray();
                    var d = ByteSupportTrailAnalyzer.Minimum(window).Minimum;
                    var dual = window.Reverse().Select(l => new ByteLayer(Invert(l.PermutationAfter), Invert(l.PermutationBefore))).ToArray();
                    var l2 = ByteSupportTrailAnalyzer.Minimum(dual).Minimum;
                    rows.Add((job.Item1, job.i, "diff", start, rounds, string.Create(Inv, $"4,{job.Item1},{job.i},diff,{start},{rounds},{d}")));
                    rows.Add((job.Item1, job.i, "lin", start, rounds, string.Create(Inv, $"4,{job.Item1},{job.i},lin,{start},{rounds},{l2}")));
                }
            }
        });

        var lines = rows.OrderBy(r => r.Dataset, StringComparer.Ordinal).ThenBy(r => r.Index).ThenBy(r => r.Direction, StringComparer.Ordinal).ThenBy(r => r.Rounds).ThenBy(r => r.Start).Select(r => r.Line);
        File.WriteAllText(Path.Combine(dir, "m06_multiround_windows_cs.csv"), "version,dataset,index,direction,start,rounds,minimum\n" + string.Join('\n', lines) + "\n");
        Assert.Equal((StudyCount + HoldoutCount) * 28 * 2, rows.Count);
    }
}
