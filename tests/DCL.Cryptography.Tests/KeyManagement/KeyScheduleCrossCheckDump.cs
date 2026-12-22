using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.KeyManagement;

namespace DCL.Cryptography.Tests.KeyManagement;

/// <summary>
/// KEY_SCHEDULE_SPECIFICATION.md section 6 item 3: writes the C# key schedule for 1,024 deterministic tuples (MK, salt, mode, aeadId, n) to a CSV that
/// <c>tools/research/crosscheck_m07_keyschedule.py</c> compares with the independent Python oracle. The inputs follow a fixed design rule (below) that the
/// Python script re-derives on its own, so the compared key set never comes from the data. Gated: set DCL_M07_KS_DUMP to the output path.
/// <para>Design rule, row i = 0 .. 1023: <c>MK = SHA256("DCL-M07-KS-XCHECK" || U32BE(i))</c>, <c>salt = SHA256(MK)</c>, <c>mode = 1 + (i AND 1)</c>,
/// <c>aeadId = 1 + ((i SHR 1) AND 1)</c>, <c>n = [1, 2, 8, 9, 127, 128, 255, 256][i]</c> for i &lt; 8, otherwise <c>n = 1 + (salt[0] MOD 16)</c>.</para>
/// </summary>
public sealed class KeyScheduleCrossCheckDump
{
    public const int Rows = 1024;

    private static readonly int[] BoundaryCounts = [1, 2, 8, 9, 127, 128, 255, 256];

    internal static (byte[] Mk, byte[] Salt, byte Mode, byte Aead, int N) Inputs(int i)
    {
        var prefix = "DCL-M07-KS-XCHECK"u8;
        var message = new byte[prefix.Length + 4];
        prefix.CopyTo(message);
        BinaryPrimitives.WriteUInt32BigEndian(message.AsSpan(prefix.Length), (uint)i);
        var mk = SHA256.HashData(message);
        var salt = SHA256.HashData(mk);
        var n = i < BoundaryCounts.Length ? BoundaryCounts[i] : 1 + (salt[0] % 16);
        return (mk, salt, (byte)(1 + (i & 1)), (byte)(1 + ((i >> 1) & 1)), n);
    }

    [Fact]
    public void Design_rule_covers_every_mode_aead_pair_and_the_boundary_counts()
    {
        var seen = new HashSet<(byte, byte)>();
        var counts = new HashSet<int>();
        for (var i = 0; i < Rows; i++)
        {
            var (_, _, mode, aead, n) = Inputs(i);
            seen.Add((mode, aead));
            counts.Add(n);
        }

        Assert.Equal(4, seen.Count);
        Assert.Contains(1, counts);
        Assert.Contains(256, counts);
        Assert.Contains(8, counts);
    }

    [Fact]
    public void Dump_key_schedule_for_the_python_cross_check()
    {
        var path = Environment.GetEnvironmentVariable("DCL_M07_KS_DUMP");
        Assert.SkipWhen(string.IsNullOrEmpty(path), "Set DCL_M07_KS_DUMP=<file> to write the key-schedule cross-check CSV.");

        var sb = new StringBuilder("index,mode,aead_id,n,master_key,salt,k_a,k_t,round_keys,iv\n");
        for (var i = 0; i < Rows; i++)
        {
            var (mk, salt, mode, aead, n) = Inputs(i);
            var ka = new byte[32];
            var kt = new byte[32];
            var rk = new byte[16 * n];
            var iv = new byte[16];
            DclKeySchedule.DeriveAeadKey(mk, salt, mode, aead, ka);
            DclKeySchedule.DeriveTransformKey(mk, salt, kt);
            DclKeySchedule.DeriveRoundKeys(kt, n, rk);
            DclKeySchedule.DeriveIv(kt, n, iv);
            sb.Append(CultureInfo.InvariantCulture, $"{i},{mode},{aead},{n},{Lower(mk)},{Lower(salt)},{Lower(ka)},{Lower(kt)},{Lower(rk)},{Lower(iv)}\n");
        }

        File.WriteAllText(path!, sb.ToString(), new UTF8Encoding(false));
        Assert.True(File.Exists(path));
    }

    private static string Lower(byte[] b) => Convert.ToHexStringLower(b);
}
