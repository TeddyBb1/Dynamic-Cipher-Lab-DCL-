using System.IO.Compression;
using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>Task B: real files through the CLI end to end, in both modes and both AEADs (a platform without an algorithm is not faked: its cases are not generated).</summary>
[Collection("CliOutputWriter")] // OutputWriter has process-wide state (one pending write, the Ctrl+C close flag)
public sealed class CliCorpusRoundTripTests
{
    public static TheoryData<string, string, string> Cases()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var name in Corpus.Names)
        {
            foreach (var mode in new[] { "aead", "dcl" })
            {
                foreach (var aead in new[] { "aes", "chacha" })
                {
                    if (aead == "aes" ? CliSandbox.AesSupported : CliSandbox.ChaChaSupported)
                    {
                        data.Add(name, mode, aead);
                    }
                }
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void Round_trip_preserves_the_hash_and_leaves_originals_untouched(string name, string mode, string aead)
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        var original = Corpus.Build(name);
        var src = sb.P("in", name);
        Directory.CreateDirectory(sb.P("in"));
        File.WriteAllBytes(src, original);
        File.SetLastWriteTimeUtc(src, new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc));
        var hash = CliSandbox.Sha(src);
        var stamp = File.GetLastWriteTimeUtc(src);
        sb.Dir("enc");
        sb.Dir("dec");

        var first = sb.Run("encrypt", "--key", key, "--in", src, "--out", sb.P("enc", "a.dcl"), "--mode", mode, "--aead", aead);
        var second = sb.Run("encrypt", "--key", key, "--in", src, "--out", sb.P("enc", "b.dcl"), "--mode", mode, "--aead", aead);
        Assert.Equal(0, first.Code);
        Assert.Equal(0, second.Code);
        var a = File.ReadAllBytes(sb.P("enc", "a.dcl"));
        var b = File.ReadAllBytes(sb.P("enc", "b.dcl"));
        Assert.False(a.AsSpan().SequenceEqual(b), "two encryptions of one file must differ");
        if (mode == "aead")
        {
            Assert.Equal(ContainerLimits.Overhead + original.Length, a.Length);
        }
        else
        {
            Assert.True(a.Length >= ContainerLimits.Overhead + original.Length && (a.Length - ContainerLimits.Overhead) % 16 == 0);
        }

        Assert.Equal(0, sb.Run("verify", "--key", key, "--in", sb.P("enc", "a.dcl")).Code);
        var inspect = sb.Run("inspect", "--in", sb.P("enc", "a.dcl"));
        Assert.Equal(0, inspect.Code);
        Assert.Contains(mode == "aead" ? "mode: 1" : "mode: 2", inspect.Out, StringComparison.Ordinal);
        Assert.Contains(aead == "aes" ? "aead: 1" : "aead: 2", inspect.Out, StringComparison.Ordinal);

        var dec = sb.Run("decrypt", "--key", key, "--in", sb.P("enc", "a.dcl"), "--out", sb.P("dec", name));
        Assert.Equal(0, dec.Code);
        Assert.Equal(hash, CliSandbox.Sha(sb.P("dec", name)));
        Assert.Single(sb.Files(sb.P("dec")));
        Assert.Equal(2, sb.Files(sb.P("enc")).Length);

        Assert.Equal(hash, CliSandbox.Sha(src));
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(src));

        // T3: what must never be printed is the key and the plaintext, not the public salt.
        var printed = dec.Out + dec.Err + first.Out + first.Err + second.Out + second.Err;
        var keyBytes = File.ReadAllBytes(key);
        Assert.DoesNotContain(Convert.ToHexStringLower(keyBytes), printed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(keyBytes), printed, StringComparison.Ordinal);
        if (original.Length >= 16)
        {
            Assert.DoesNotContain(Convert.ToHexStringLower(original.AsSpan(0, 16)), printed, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(original.AsSpan(0, 16)), printed, StringComparison.Ordinal);
        }
    }

    private static void AssertPdfLengthAndXref(string pdf)
    {
        // The /Length of the content stream must equal the real number of bytes between "stream\n" and "\nendstream".
        var lengthAt = pdf.IndexOf("/Length ", StringComparison.Ordinal) + 8;
        var declared = int.Parse(pdf[lengthAt..pdf.IndexOf(' ', lengthAt)], System.Globalization.CultureInfo.InvariantCulture);
        var start = pdf.IndexOf("stream\n", StringComparison.Ordinal) + "stream\n".Length;
        var end = pdf.IndexOf("\nendstream", StringComparison.Ordinal);
        Assert.Equal(end - start, declared);

        // Every xref entry points at "N 0 obj".
        var xrefAt = int.Parse(pdf[(pdf.LastIndexOf("startxref\n", StringComparison.Ordinal) + 10)..].Split('\n')[0], System.Globalization.CultureInfo.InvariantCulture);
        var entries = pdf[xrefAt..].Split('\n').Skip(3).Take(5).ToArray();
        for (var i = 0; i < entries.Length; i++)
        {
            var offset = int.Parse(entries[i][..10], System.Globalization.CultureInfo.InvariantCulture);
            Assert.StartsWith($"{i + 1} 0 obj", pdf[offset..], StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Generated_corpus_files_are_really_of_the_claimed_types()
    {
        var png = Corpus.Build("image.png");
        Assert.True(png.AsSpan(0, 8).SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }));
        Assert.Equal(0xAE426082u, Corpus.Crc32("IEND"u8));
        var jpg = Corpus.Build("photo-like.jpg");
        Assert.Equal(0xFF, jpg[0]);
        Assert.Equal(0xD8, jpg[1]);
        Assert.Equal(0xD9, jpg[^1]);
        var pdf = System.Text.Encoding.ASCII.GetString(Corpus.Build("document.pdf"));
        Assert.StartsWith("%PDF-1.4", pdf, StringComparison.Ordinal);
        AssertPdfLengthAndXref(pdf);
        var xrefAt = int.Parse(pdf[(pdf.LastIndexOf("startxref\n", StringComparison.Ordinal) + 10)..].Split('\n')[0], System.Globalization.CultureInfo.InvariantCulture);
        Assert.StartsWith("xref", pdf[xrefAt..], StringComparison.Ordinal);
        using var zip = new ZipArchive(new MemoryStream(Corpus.Build("archive.zip")));
        Assert.Equal(3, zip.Entries.Count);
        var text = System.Text.Encoding.UTF8.GetString(Corpus.Build("text-ro.txt"));
        Assert.Contains("țara", text, StringComparison.Ordinal);
        Assert.Contains("Școală", System.Text.Encoding.UTF8.GetString(zip.GetEntry("ro.txt")!.Open().ReadAllBytesForTest()), StringComparison.Ordinal);
    }
}


internal static class StreamTestExtensions
{
    public static byte[] ReadAllBytesForTest(this Stream stream)
    {
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }
}
