using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>Real files built programmatically: UTF-8 text with Romanian diacritics, a valid PNG, a JPEG-like byte file, a minimal valid PDF, a ZIP, random bytes and boundary sizes.</summary>
internal static class Corpus
{
    public static bool LargeEnabled => Environment.GetEnvironmentVariable("DCL_RUN_M07_LARGE") == "1";

    public static IEnumerable<string> Names
    {
        get
        {
            string[] names = ["text-ro.txt", "image.png", "photo-like.jpg", "document.pdf", "archive.zip", "random.bin", "size-0.bin", "size-1.bin", "size-15.bin", "size-16.bin", "size-17.bin", "size-1MiB.bin"];
            foreach (var n in names)
            {
                yield return n;
            }

            if (LargeEnabled)
            {
                yield return "size-10MiB.bin";
            }
        }
    }

    public static byte[] Build(string name) => name switch
    {
        "text-ro.txt" => Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Ședința a început în țara noastră: părinții și frații își țin cuvântul. ĂÂÎȘȚ ăâîșț — „Încă o linie\u201D.\r\n", 60))),
        "image.png" => Png(),
        "photo-like.jpg" => JpegLike(),
        "document.pdf" => Pdf(),
        "archive.zip" => Zip(),
        "random.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(100 * 1024),
        "size-0.bin" => [],
        "size-1.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(1),
        "size-15.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(15),
        "size-16.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(16),
        "size-17.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(17),
        "size-1MiB.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(1024 * 1024),
        "size-10MiB.bin" => System.Security.Cryptography.RandomNumberGenerator.GetBytes(10 * 1024 * 1024),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    public static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in data)
        {
            crc ^= b;
            for (var k = 0; k < 8; k++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }

        return ~crc;
    }

    private static byte[] Png()
    {
        const int w = 16, h = 16;
        var raw = new byte[h * (1 + w * 3)];
        for (var y = 0; y < h; y++)
        {
            var row = y * (1 + w * 3);
            raw[row] = 0; // filter: none
            for (var x = 0; x < w; x++)
            {
                raw[row + 1 + x * 3] = (byte)(x * 16);
                raw[row + 2 + x * 3] = (byte)(y * 16);
                raw[row + 3 + x * 3] = (byte)((x + y) * 8);
            }
        }

        using var z = new MemoryStream();
        using (var zs = new ZLibStream(z, CompressionLevel.Optimal, leaveOpen: true))
        {
            zs.Write(raw);
        }

        var ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr, w);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4), h);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // RGB

        using var png = new MemoryStream();
        png.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        Chunk(png, "IHDR", ihdr);
        Chunk(png, "IDAT", z.ToArray());
        Chunk(png, "IEND", []);
        return png.ToArray();
    }

    private static void Chunk(Stream s, string type, byte[] data)
    {
        Span<byte> four = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(four, (uint)data.Length);
        s.Write(four);
        var body = new byte[4 + data.Length];
        Encoding.ASCII.GetBytes(type).CopyTo(body, 0);
        data.CopyTo(body, 4);
        s.Write(body);
        BinaryPrimitives.WriteUInt32BigEndian(four, Crc32(body));
        s.Write(four);
    }

    private static byte[] JpegLike()
    {
        var body = System.Security.Cryptography.RandomNumberGenerator.GetBytes(8000);
        for (var i = 0; i < body.Length; i++)
        {
            if (body[i] == 0xFF)
            {
                body[i] = 0xFE; // keep the marker bytes unambiguous
            }
        }

        byte[] head = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00];
        return [.. head, .. body, 0xFF, 0xD9];
    }

    private const string Content = "BT /F1 12 Tf 20 100 Td (DCL test) Tj ET";

    private static byte[] Pdf()
    {
        var sb = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        string[] objects =
        [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            $"<< /Length {Content.Length} >>\nstream\n{Content}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ];
        for (var i = 0; i < objects.Length; i++)
        {
            offsets.Add(sb.Length);
            sb.Append(i + 1).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
        }

        var xref = sb.Length;
        sb.Append("xref\n0 6\n0000000000 65535 f \n");
        foreach (var o in offsets)
        {
            sb.Append(o.ToString("D10", System.Globalization.CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        }

        sb.Append("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static byte[] Zip()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            Add(zip, "ro.txt", Encoding.UTF8.GetBytes("Ținut în Școală: ăâîșț\n"));
            Add(zip, "random.bin", System.Security.Cryptography.RandomNumberGenerator.GetBytes(4096));
            Add(zip, "empty.txt", []);
        }

        return ms.ToArray();
    }

    private static void Add(ZipArchive zip, string name, byte[] content)
    {
        using var s = zip.CreateEntry(name).Open();
        s.Write(content);
    }
}
