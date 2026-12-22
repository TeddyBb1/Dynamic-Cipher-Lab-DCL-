using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DCL.Cryptography.KeyManagement;

namespace DCL.Cryptography.Tests.KeyManagement;

/// <summary>
/// M07 performance, item "key derivation measured separately": times the internal <see cref="DclKeySchedule"/> directly (the benchmark tool only sees the
/// public API). Gated: set DCL_M07_KS_TIMING to the output CSV path; run in Release on an otherwise idle machine. A timing is a cost, never a security figure.
/// </summary>
public sealed class KeyScheduleTimingDump
{
    private const int Warmup = 200;
    private const int Reps = 2001;

    [Fact]
    public void Time_the_key_schedule_steps()
    {
        var path = Environment.GetEnvironmentVariable("DCL_M07_KS_TIMING");
        Assert.SkipWhen(string.IsNullOrEmpty(path), "Set DCL_M07_KS_TIMING=<file> to time the key schedule.");

        var mk = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(32);
        var ka = new byte[32];
        var kt = new byte[32];
        var rk = new byte[16 * 8];
        var iv = new byte[16];
        DclKeySchedule.DeriveTransformKey(mk, salt, kt);

        var steps = new (string Name, Action Run)[]
        {
            ("DeriveAeadKey (K_A, HKDF Extract+Expand)", () => DclKeySchedule.DeriveAeadKey(mk, salt, 2, 1, ka)),
            ("DeriveTransformKey (K_T, HKDF Extract+Expand)", () => DclKeySchedule.DeriveTransformKey(mk, salt, kt)),
            ("DeriveRoundKeys n=8 (8 HKDF-Expand)", () => DclKeySchedule.DeriveRoundKeys(kt, 8, rk)),
            ("DeriveIv (1 HKDF-Expand)", () => DclKeySchedule.DeriveIv(kt, 8, iv)),
            ("full mode-2 schedule (K_A, K_T, 8 round keys, IV)", () =>
            {
                DclKeySchedule.DeriveAeadKey(mk, salt, 2, 1, ka);
                DclKeySchedule.DeriveTransformKey(mk, salt, kt);
                DclKeySchedule.DeriveRoundKeys(kt, 8, rk);
                DclKeySchedule.DeriveIv(kt, 8, iv);
            }),
        };

        var sb = new StringBuilder("operation,reps,median_us,min_us,max_us\n");
        foreach (var (name, run) in steps)
        {
            for (var i = 0; i < Warmup; i++)
            {
                run();
            }

            var samples = new double[Reps];
            for (var i = 0; i < Reps; i++)
            {
                var t0 = Stopwatch.GetTimestamp();
                run();
                samples[i] = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;
            }

            Array.Sort(samples);
            sb.Append(CultureInfo.InvariantCulture, $"\"{name}\",{Reps},{samples[Reps / 2]:F3},{samples[0]:F3},{samples[^1]:F3}\n");
        }

        CryptographicOperations.ZeroMemory(mk);
        CryptographicOperations.ZeroMemory(ka);
        CryptographicOperations.ZeroMemory(kt);
        CryptographicOperations.ZeroMemory(rk);
        CryptographicOperations.ZeroMemory(iv);
        File.WriteAllText(path!, sb.ToString(), new UTF8Encoding(false));
    }
}
