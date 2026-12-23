using System.Security.Cryptography;
using DCL.Cryptography.Generation;
using DCL.Cryptography.Transformations;
using static DCL.Cryptography.Tests.Experiments.M09Characterization;

namespace DCL.Cryptography.Tests.Experiments;

/// <summary>
/// Checks of the M09 experiment code (fast, always run) and the gated runs. Run with DCL_RUN_M09=pilot|main|small and DCL_M09_OUT=&lt;dir&gt;;
/// DCL_M09_FOLLOWUP="cls/dataset/index/key;..." runs the pre-registered follow-up of the protocol, section 6.
/// </summary>
public sealed class M09ExperimentTests
{
    private static void Encrypt(AesRounds aes, Span<byte> s)
    {
        for (var r = 0; r < aes.Count; r++)
        {
            aes.Round(r, s);
        }
    }

    [Fact]
    public void The_AES_control_is_AES_128_FIPS_197_C1_and_matches_dotnet_on_random_keys()
    {
        using (var fips = new AesRounds(Convert.FromHexString("000102030405060708090a0b0c0d0e0f")))
        {
            var s = Convert.FromHexString("00112233445566778899aabbccddeeff");
            Encrypt(fips, s);
            Assert.Equal("69c4e0d86a7b0430d8cdb78070b4c55a", Convert.ToHexStringLower(s));
        }

        var stream = new M09Characterization.Stream("DCL-M09/test/aes");
        for (var t = 0; t < 32; t++)
        {
            var key = stream.Take(16);
            var block = stream.Take(16);
            using var dotnet = Aes.Create();
            dotnet.Key = key;
            var expected = dotnet.EncryptEcb(block, PaddingMode.None);
            using var ours = new AesRounds(key);
            Encrypt(ours, block);
            Assert.Equal(expected, block);
        }
    }

    [Fact]
    public void The_round_split_reproduces_the_real_8_round_V4_function_and_the_variants_are_what_they_claim()
    {
        var profile = CipherProfileGeneratorV4.Generate(Seed("study", 0));
        var master = H("DCL-M09/test/key");
        var x = H("DCL-M09/test/x").AsSpan(0, 16).ToArray();

        using (var split = Build("v4", profile, master))
        using (var real = ExperimentalTransformationPipeline.Create(profile, RoundKeys(master, 8)))
        {
            var a = x.ToArray();
            var b = x.ToArray();
            for (var r = 0; r < split.Count; r++)
            {
                split.Round(r, a);
            }

            real.Forward(b);
            Assert.Equal(b, a);
        }

        var z = new Sizes(4, 4, 1, 8, 4);
        using (var affine = Build("affine", profile, master))
        {
            Assert.Equal(8, Measure(affine, new M09Characterization.Stream("t1"), z, true)[7].M5Hold); // affine: every pair
        }

        using (var nomix = Build("nomix", profile, master))
        {
            Assert.True(Measure(nomix, new M09Characterization.Stream("t2"), z, true)[7].M1Zero >= 128 * 120); // one byte per byte
        }

        using (var slide = Build("slide", profile, master))
        {
            Assert.Equal(4, Measure(slide, new M09Characterization.Stream("t3"), z, true)[7].M6Hold);
        }

        using var v4 = Build("v4", profile, master);
        var rows = Measure(v4, new M09Characterization.Stream("t4"), z, true);
        Assert.Equal(0, rows[7].M5Hold);
        Assert.Equal(0, rows[7].M6Hold);
        Assert.Equal(8, rows.Length);
    }

    [Fact]
    public void M09_run()
    {
        var mode = Environment.GetEnvironmentVariable("DCL_RUN_M09");
        Assert.SkipWhen(string.IsNullOrEmpty(mode), "Set DCL_RUN_M09=pilot|main|small and DCL_M09_OUT to run the M09 experiment.");
        var dir = Environment.GetEnvironmentVariable("DCL_M09_OUT") ?? Path.Combine(Path.GetTempPath(), "dcl-m09");
        var threads = Math.Max(1, Environment.ProcessorCount / 2);
        var followup = Environment.GetEnvironmentVariable("DCL_M09_FOLLOWUP");
        if (!string.IsNullOrEmpty(followup))
        {
            var list = followup.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(s => s.Split('/')).Select(p => new Instance(p[0], p[1], int.Parse(p[2], System.Globalization.CultureInfo.InvariantCulture), int.Parse(p[3], System.Globalization.CultureInfo.InvariantCulture))).ToList();
            Write(dir, "m09_followup", "followup", list, Sizes.Followup, "/followup", threads);
            return;
        }

        Write(dir, "m09_" + mode, mode!, Plan(mode!), mode == "small" ? Sizes.Small : Sizes.Main, string.Empty, threads);
    }
}
