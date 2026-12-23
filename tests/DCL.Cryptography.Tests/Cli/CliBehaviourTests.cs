using System.Buffers.Binary;
using DCL.Cli;
using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>Usage, refusal to overwrite, wrong key, limits and cleanup of the CLI (exit codes 0, 2, 3, 4, 5).</summary>
[Collection("CliOutputWriter")] // OutputWriter has process-wide state (one pending write, the Ctrl+C close flag)
public sealed class CliBehaviourTests
{
    private static readonly byte[] Marker = System.Text.Encoding.ASCII.GetBytes("PLAINTEXT-MARKER-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ-");

    private static byte[] MarkedPlaintext() => [.. Enumerable.Repeat(Marker, 8).SelectMany(m => m)];

    [Theory]
    [InlineData("")]
    [InlineData("frobnicate")]
    [InlineData("encrypt")]
    [InlineData("encrypt --key k --in i --out o --mode x")]
    [InlineData("encrypt --key k --in i --out o --aead x")]
    [InlineData("encrypt --key k --key k2 --in i --out o")]
    [InlineData("decrypt --bogus x")]
    [InlineData("inspect --in")]
    public void Usage_errors_exit_2_and_touch_nothing(string commandLine)
    {
        using var sb = new CliSandbox();
        // The placeholders k, i and o become paths inside the sandbox, so a misdirected write would be visible; the current directory is watched too.
        var args = commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(a => a switch { "k" => sb.P("k"), "k2" => sb.P("k2"), "i" => sb.P("i"), "o" => sb.P("o"), _ => a }).ToArray();
        var cwdBefore = CliSandbox.Snapshot(Directory.GetCurrentDirectory());
        var r = sb.Run(args);
        Assert.Equal(2, r.Code);
        Assert.Empty(CliSandbox.Snapshot(sb.Root));
        Assert.Equal(cwdBefore, CliSandbox.Snapshot(Directory.GetCurrentDirectory()));
    }

    [Fact]
    public void Help_exits_0()
    {
        using var sb = new CliSandbox();
        Assert.Equal(0, sb.Run("--help").Code);
    }

    [Fact]
    public void Keygen_writes_32_random_bytes_prints_none_and_refuses_to_overwrite()
    {
        using var sb = new CliSandbox();
        var path = sb.P("k.key");
        var r = sb.Run("keygen", "--out", path);
        Assert.Equal(0, r.Code);
        var bytes = File.ReadAllBytes(path);
        Assert.Equal(32, bytes.Length);
        Assert.DoesNotContain(Convert.ToHexStringLower(bytes), r.Out + r.Err, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(bytes), r.Out + r.Err, StringComparison.Ordinal);
        var before = CliSandbox.Sha(path);
        var again = sb.Run("keygen", "--out", path);
        Assert.Equal(5, again.Code);
        Assert.Equal(before, CliSandbox.Sha(path));
        Assert.Single(sb.Files(sb.Root));
        var other = sb.NewKey("k2.key");
        Assert.NotEqual(before, CliSandbox.Sha(other));
    }

    [Fact]
    public void Existing_output_is_never_overwritten_by_any_command()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        var src = sb.P("in.txt");
        File.WriteAllText(src, "data");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", src, "--out", sb.P("e.dcl")).Code);
        foreach (var (command, args) in new[]
        {
            ("encrypt", new[] { "encrypt", "--key", key, "--in", src, "--out", sb.P("victim") }),
            ("decrypt", new[] { "decrypt", "--key", key, "--in", sb.P("e.dcl"), "--out", sb.P("victim") }),
            ("profile", new[] { "profile", "--out", sb.P("victim") }),
            ("platform", new[] { "platform", "--out", sb.P("victim") }),
        })
        {
            File.WriteAllText(sb.P("victim"), "precious");
            var stamp = File.GetLastWriteTimeUtc(sb.P("victim"));
            var before = sb.Files(sb.Root);
            var r = sb.Run(args);
            Assert.True(r.Code == 5, command);
            Assert.Equal("precious", File.ReadAllText(sb.P("victim")));
            Assert.Equal(stamp, File.GetLastWriteTimeUtc(sb.P("victim")));
            Assert.Equal(before, sb.Files(sb.Root));
            File.Delete(sb.P("victim"));
        }

        // An existing directory at the output path is refused as well.
        Directory.CreateDirectory(sb.P("dirvictim"));
        Assert.Equal(5, sb.Run("profile", "--out", sb.P("dirvictim")).Code);
    }

    [Fact]
    public void Wrong_key_exits_4_and_leaves_no_output_for_decrypt_and_verify()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        var wrong = sb.NewKey("wrong.bin");
        File.WriteAllBytes(sb.P("m.bin"), MarkedPlaintext());
        foreach (var mode in new[] { "aead", "dcl" })
        {
            var enc = sb.P(mode + ".dcl");
            Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("m.bin"), "--out", enc, "--mode", mode).Code);
            var before = CliSandbox.Snapshot(sb.Root);
            var d = sb.Run("decrypt", "--key", wrong, "--in", enc, "--out", sb.P("out-" + mode));
            Assert.Equal(4, d.Code);
            Assert.Contains("Decryption failed.", d.Err, StringComparison.Ordinal);
            Assert.Equal(4, sb.Run("verify", "--key", wrong, "--in", enc).Code);
            Assert.Equal(before, CliSandbox.Snapshot(sb.Root)); // listing, lengths and hashes: nothing created, removed or modified
        }
    }

    [Fact]
    public void Key_file_of_the_wrong_size_or_missing_is_refused()
    {
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("in.txt"), "x");
        var sizes = new (string Name, byte[] Content)[]
        {
            ("k0", []),
            ("k31", new byte[31]),
            ("k33", new byte[33]),
            ("k64hex", System.Text.Encoding.ASCII.GetBytes(Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)))),
            ("k1MiB", new byte[1024 * 1024]),
        };
        foreach (var (name, content) in sizes)
        {
            File.WriteAllBytes(sb.P(name), content);
            var before = CliSandbox.Snapshot(sb.Root);
            Assert.Equal(2, sb.Run("encrypt", "--key", sb.P(name), "--in", sb.P("in.txt"), "--out", sb.P("o")).Code);
            Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        }

        Assert.Equal(5, sb.Run("encrypt", "--key", sb.P("missing.key"), "--in", sb.P("in.txt"), "--out", sb.P("o")).Code);
        Assert.False(File.Exists(sb.P("o")));
    }

    [Fact]
    public void A_directory_as_the_output_exits_5_and_changes_nothing()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("in.txt"), "x");
        Directory.CreateDirectory(sb.P("adir"));
        File.WriteAllText(sb.P("adir", "inside.txt"), "inside");
        var before = CliSandbox.Snapshot(sb.Root);
        Assert.Equal(5, sb.Run("keygen", "--out", sb.P("adir")).Code);
        Assert.Equal(5, sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("adir")).Code);
        Assert.Equal(5, sb.Run("profile", "--out", sb.P("adir")).Code);
        Assert.Equal(5, sb.Run("platform", "--out", sb.P("adir")).Code);
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void Keygen_restricts_the_key_file_to_the_current_user_with_a_protected_ACL()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACL check.");
        using var sb = new CliSandbox();
        var path = sb.NewKey("acl.key");
        var security = new FileInfo(path).GetAccessControl(System.Security.AccessControl.AccessControlSections.Access);
        Assert.True(security.AreAccessRulesProtected, "inheritance must be disabled");
        var rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)).Cast<System.Security.AccessControl.FileSystemAccessRule>().ToList();
        var me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var rule = Assert.Single(rules);
        Assert.Equal(me, rule.IdentityReference);
        Assert.Equal(System.Security.AccessControl.AccessControlType.Allow, rule.AccessControlType);
        Assert.False(rule.IsInherited);
        Assert.Equal(32, new FileInfo(path).Length);
    }

    // --- tampering ------------------------------------------------------------------------------------------

    public static TheoryData<string, string, int, int, int> Tamper()
    {
        // name, mode, offset, xor mask, expected exit code (3 = format rejected before any key use, 4 = authentication failed)
        var d = new TheoryData<string, string, int, int, int>();
        foreach (var mode in new[] { "aead", "dcl" })
        {
            var seedCode = mode == "aead" ? 3 : 4; // mode 1 requires a zero seed (format); mode 2 authenticates it (header is the AAD)
            d.Add("magic", mode, 0, 0x01, 3);
            d.Add("version", mode, 5, 0x01, 3);
            d.Add("mode-byte", mode, 6, 0x03, 3);
            d.Add("aead-id-undefined", mode, 7, 0x04, 3);
            d.Add("aead-id-swapped", mode, 7, 0x03, CliSandbox.ChaChaSupported ? 4 : 5);
            d.Add("key-schedule-version", mode, 8, 0x03, 3);
            d.Add("flags", mode, 9, 0x01, 3);
            d.Add("generator-version", mode, 11, 0x01, 3);
            d.Add("salt-first", mode, 12, 0x01, 4);
            d.Add("salt-last", mode, 43, 0x80, 4);
            d.Add("nonce-first", mode, 44, 0x01, 4);
            d.Add("nonce-last", mode, 55, 0x80, 4);
            d.Add("seed-first", mode, 56, 0x01, seedCode);
            d.Add("seed-last", mode, 87, 0x80, seedCode);
            d.Add("payload-length", mode, 95, 0x10, 3);
            d.Add("ciphertext-first", mode, 96, 0x01, 4);
            d.Add("ciphertext-mid", mode, 96 + 100, 0x40, 4);
            d.Add("tag-first", mode, -16, 0x01, 4);
            d.Add("tag-last", mode, -1, 0x80, 4);
        }

        return d;
    }

    [Theory]
    [MemberData(nameof(Tamper))]
    public void Modified_header_ciphertext_or_tag_is_rejected_with_no_output(string region, string mode, int offset, int mask, int expected)
    {
        Assert.NotNull(region);
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        sb.Dir("orig");
        File.WriteAllBytes(sb.P("orig", "m.bin"), MarkedPlaintext());
        var good = sb.P("orig", "good.dcl");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("orig", "m.bin"), "--out", good, "--mode", mode).Code);
        var bytes = File.ReadAllBytes(good);
        var index = offset < 0 ? bytes.Length + offset : offset;
        bytes[index] ^= (byte)mask;
        var work = sb.Dir("work");
        File.WriteAllBytes(Path.Combine(work, "t.dcl"), bytes);

        AssertRejected(sb, key, work, expected);
    }

    [Theory]
    [InlineData("aead", 1)]
    [InlineData("dcl", 1)]
    [InlineData("aead", 96 + 8)]
    [InlineData("dcl", 96 + 8)]
    public void Truncation_and_trailing_bytes_are_rejected_as_format_errors(string mode, int removeOrAdd)
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        sb.Dir("orig");
        File.WriteAllBytes(sb.P("orig", "m.bin"), MarkedPlaintext());
        var good = sb.P("orig", "good.dcl");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("orig", "m.bin"), "--out", good, "--mode", mode).Code);
        var bytes = File.ReadAllBytes(good);
        var variants = new List<byte[]>
        {
            bytes[..^removeOrAdd],
            bytes.Concat(new byte[removeOrAdd]).ToArray(),
            bytes[..95],
            bytes[..0],
            bytes[..112],
        };
        foreach (var variant in variants)
        {
            var work = sb.Dir("work-" + variants.IndexOf(variant) + "-" + variant.Length);
            File.WriteAllBytes(Path.Combine(work, "t.dcl"), variant);
            AssertRejected(sb, key, work, 3);
        }
    }

    [Fact]
    public void Mode_two_profile_seed_and_generator_version_are_authenticated()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        sb.Dir("orig");
        File.WriteAllBytes(sb.P("orig", "m.bin"), MarkedPlaintext());
        var good = sb.P("orig", "good.dcl");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("orig", "m.bin"), "--out", good, "--mode", "dcl").Code);
        var bytes = File.ReadAllBytes(good);

        var seedChanged = (byte[])bytes.Clone();
        seedChanged[62] ^= 0x01;
        AssertRejected(sb, key, WriteWork(sb, "seed", seedChanged), 4);

        var versionChanged = (byte[])bytes.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(versionChanged.AsSpan(10), 5);
        AssertRejected(sb, key, WriteWork(sb, "ver", versionChanged), 3);

        var versionZero = (byte[])bytes.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(versionZero.AsSpan(10), 0);
        AssertRejected(sb, key, WriteWork(sb, "ver0", versionZero), 3);

        // Mode 1 relabelled as mode 2 (and the reverse) is a structural contradiction.
        var relabelled = (byte[])bytes.Clone();
        relabelled[6] = 1;
        AssertRejected(sb, key, WriteWork(sb, "relabel", relabelled), 3);
    }

    private static string WriteWork(CliSandbox sb, string name, byte[] bytes)
    {
        var work = sb.Dir("work-" + name);
        File.WriteAllBytes(Path.Combine(work, "t.dcl"), bytes);
        return work;
    }

    /// <summary>
    /// Decrypt and verify must both give <paramref name="expected"/>; the work directory is byte-for-byte unchanged and no plaintext byte exists anywhere:
    /// the scan covers every directory of the sandbox, the system temp directory and the current directory, and a positive control proves it can see the marker.
    /// </summary>
    private static void AssertRejected(CliSandbox sb, string key, string work, int expected)
    {
        var started = DateTime.UtcNow.AddSeconds(-1);
        var input = Path.Combine(work, "t.dcl");
        var original = sb.P("orig", "m.bin");
        Assert.True(CliSandbox.ScanForMarker(Marker.AsSpan(0, 32).ToArray(), started, [sb.Root]), "positive control: the scan must find the marker in the original plaintext file");

        var before = CliSandbox.Snapshot(sb.Root);
        var d = sb.Run("decrypt", "--key", key, "--in", input, "--out", Path.Combine(work, "out.bin"));
        Assert.Equal(expected, d.Code);
        var v = sb.Run("verify", "--key", key, "--in", input);
        Assert.Equal(expected, v.Code);
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        Assert.False(CliSandbox.ScanForMarker(Marker.AsSpan(0, 32).ToArray(), started, [sb.Root], original), "plaintext marker found on disk");

        var text = d.Out + d.Err + v.Out + v.Err;
        Assert.DoesNotContain(Convert.ToHexStringLower(Marker), text, StringComparison.Ordinal);
        Assert.DoesNotContain(System.Text.Encoding.ASCII.GetString(Marker, 0, 20), text, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexStringLower(File.ReadAllBytes(key)), text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(File.ReadAllBytes(key)), text, StringComparison.Ordinal);
    }

    // --- limits ---------------------------------------------------------------------------------------------

    private static byte[] Header(byte mode, ulong payload, byte aead = 1)
    {
        var h = new byte[ContainerLimits.HeaderLength];
        ContainerHeader.Write(h, (DclMode)mode, (AeadAlgorithm)aead, 0);
        BinaryPrimitives.WriteUInt64BigEndian(h.AsSpan(88), payload);
        return h;
    }

    [Theory]
    [InlineData((byte)1, (ulong)(64 * 1024 * 1024 + 1))]
    [InlineData((byte)2, (ulong)(64 * 1024 * 1024 + 32))]
    [InlineData((byte)2, (ulong)(64 * 1024 * 1024 + 16))]
    [InlineData((byte)1, 0xFFFFFFFFFFFFFFFFul)]
    [InlineData((byte)2, 0x80000000ul)]
    public void A_claimed_payload_above_the_cap_or_the_real_size_is_rejected_without_a_large_allocation(byte mode, ulong claimed)
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllBytes(sb.P("h.dcl"), [.. Header(mode, claimed), .. new byte[40]]);
        var allocated = GC.GetAllocatedBytesForCurrentThread();
        var d = sb.Run("decrypt", "--key", key, "--in", sb.P("h.dcl"), "--out", sb.P("o"));
        var v = sb.Run("verify", "--key", key, "--in", sb.P("h.dcl"));
        var i = sb.Run("inspect", "--in", sb.P("h.dcl"));
        var delta = GC.GetAllocatedBytesForCurrentThread() - allocated;
        Assert.Equal(3, d.Code);
        Assert.Equal(3, v.Code);
        Assert.Equal(3, i.Code);
        Assert.True(delta < 8 * 1024 * 1024, $"allocated {delta} bytes");
        Assert.False(File.Exists(sb.P("o")));
    }

    [Fact]
    public void A_file_larger_than_the_maximum_container_is_rejected_before_it_is_read()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        using (var f = new FileStream(sb.P("huge.dcl"), FileMode.CreateNew))
        {
            f.SetLength(ContainerLimits.Overhead + (long)ContainerLimits.MaxPayloadLength + 1);
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread();
        var d = sb.Run("decrypt", "--key", key, "--in", sb.P("huge.dcl"), "--out", sb.P("o"));
        var v = sb.Run("verify", "--key", key, "--in", sb.P("huge.dcl"));
        var delta = GC.GetAllocatedBytesForCurrentThread() - allocated;
        Assert.Equal(3, d.Code);
        Assert.Equal(3, v.Code);
        Assert.True(delta < 8 * 1024 * 1024, $"allocated {delta} bytes");
        Assert.False(File.Exists(sb.P("o")));
    }

    [Fact]
    public void An_input_above_64_MiB_is_refused_for_encryption_without_reading_it()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        using (var f = new FileStream(sb.P("big.bin"), FileMode.CreateNew))
        {
            f.SetLength((64L * 1024 * 1024) + 1);
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread();
        var r = sb.Run("encrypt", "--key", key, "--in", sb.P("big.bin"), "--out", sb.P("o.dcl"));
        var delta = GC.GetAllocatedBytesForCurrentThread() - allocated;
        Assert.Equal(2, r.Code);
        Assert.True(delta < 8 * 1024 * 1024, $"allocated {delta} bytes");
        Assert.False(File.Exists(sb.P("o.dcl")));
        Assert.Equal(2, sb.Files(sb.Root).Length);
    }

    // --- cleanup after failures -----------------------------------------------------------------------------

    [Fact]
    public void A_missing_destination_directory_or_a_file_in_place_of_it_fails_with_exit_5_and_creates_nothing()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("in.txt"), "x");
        var before = sb.Files(sb.Root);
        Assert.Equal(5, sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("nodir", "o.dcl")).Code);
        Assert.Equal(5, sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("in.txt", "o.dcl")).Code);
        Assert.Equal(5, sb.Run("keygen", "--out", sb.P("nodir", "k")).Code);
        Assert.Equal(5, sb.Run("profile", "--out", sb.P("nodir", "p.txt")).Code);
        Assert.Equal(before, sb.Files(sb.Root));
    }

    [Fact]
    public void Missing_input_exits_5()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        Assert.Equal(5, sb.Run("encrypt", "--key", key, "--in", sb.P("none"), "--out", sb.P("o")).Code);
        Assert.Equal(5, sb.Run("decrypt", "--key", key, "--in", sb.P("none"), "--out", sb.P("o")).Code);
        Assert.Equal(5, sb.Run("inspect", "--in", sb.P("none")).Code);
        Assert.False(File.Exists(sb.P("o")));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void A_read_only_destination_directory_makes_the_command_fail_cleanly()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Uses a Windows deny ACL to simulate a read-only directory.");
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("in.txt"), "x");
        var dest = sb.Dir("ro");
        var info = new DirectoryInfo(dest);
        var user = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var rule = new System.Security.AccessControl.FileSystemAccessRule(user, System.Security.AccessControl.FileSystemRights.CreateFiles | System.Security.AccessControl.FileSystemRights.WriteData, System.Security.AccessControl.AccessControlType.Deny);
        var security = info.GetAccessControl();
        security.AddAccessRule(rule);
        info.SetAccessControl(security);
        try
        {
            var r = sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", Path.Combine(dest, "o.dcl"));
            Assert.Equal(5, r.Code);
        }
        finally
        {
            security = info.GetAccessControl();
            security.RemoveAccessRule(rule);
            info.SetAccessControl(security);
        }

        Assert.Empty(Directory.GetFileSystemEntries(dest));
    }

    [Fact]
    public void A_failure_after_the_temp_file_was_written_zero_fills_and_removes_it_and_never_touches_the_destination()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllBytes(sb.P("m.bin"), MarkedPlaintext());
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("m.bin"), "--out", sb.P("e.dcl"), "--mode", "aead").Code);
        sb.Dir("dest");
        var scrubbed = new List<byte[]>();
        var tempSeen = new List<string>();

        // 1. The destination appears between the temp write and the move (a race): the move without overwrite fails.
        var racing = new WriteHooks
        {
            AfterTempWritten = temp =>
            {
                tempSeen.Add(temp);
                File.WriteAllText(sb.P("dest", "out.bin"), "someone else's file");
            },
            BeforeDelete = temp => scrubbed.Add(File.ReadAllBytes(temp)),
        };
        var r1 = sb.Run(null, racing, "decrypt", "--key", key, "--in", sb.P("e.dcl"), "--out", sb.P("dest", "out.bin"));
        Assert.Equal(5, r1.Code);
        Assert.Equal("someone else's file", File.ReadAllText(sb.P("dest", "out.bin")));
        File.Delete(sb.P("dest", "out.bin"));

        // 2. An exception after the temp write.
        var failing = new WriteHooks
        {
            AfterTempWritten = temp => throw new IOException("simulated failure"),
            BeforeDelete = temp => scrubbed.Add(File.ReadAllBytes(temp)),
        };
        var r2 = sb.Run(null, failing, "decrypt", "--key", key, "--in", sb.P("e.dcl"), "--out", sb.P("dest", "out.bin"));
        Assert.Equal(5, r2.Code);

        Assert.Equal(2, scrubbed.Count);
        foreach (var content in scrubbed)
        {
            Assert.Equal(Marker.Length * 8, content.Length);
            Assert.All(content, b => Assert.Equal(0, b));
        }

        Assert.Empty(sb.Files(sb.P("dest")));
        Assert.All(tempSeen, t => Assert.False(File.Exists(t)));
    }

    // --- unsupported algorithm ------------------------------------------------------------------------------

    [Fact]
    public void An_unsupported_aead_fails_with_exit_5_and_no_fallback_and_no_output()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("in.txt"), "x");
        Func<AeadAlgorithm, bool> noChaCha = a => a != AeadAlgorithm.ChaCha20Poly1305;
        var before = CliSandbox.Snapshot(sb.Root);
        var r = sb.Run(noChaCha, null, "encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("o.dcl"), "--aead", "chacha");
        Assert.Equal(5, r.Code);
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        // The default algorithm still works under the same probe: nothing silently switched.
        Assert.Equal(0, sb.Run(noChaCha, null, "encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("a.dcl")).Code);
        Assert.Contains("aead: 1", sb.Run("inspect", "--in", sb.P("a.dcl")).Out, StringComparison.Ordinal);

        Func<AeadAlgorithm, bool> noAes = a => a != AeadAlgorithm.Aes256Gcm;
        var d = sb.Run(noAes, null, "decrypt", "--key", key, "--in", sb.P("a.dcl"), "--out", sb.P("p"));
        Assert.Equal(5, d.Code);
        Assert.Equal(5, sb.Run(noAes, null, "verify", "--key", key, "--in", sb.P("a.dcl")).Code);
        Assert.False(File.Exists(sb.P("p")));
    }

    [Fact]
    public void The_library_itself_refuses_an_unsupported_algorithm_without_fallback()
    {
        var context = new ContainerContext { IsSupported = a => a != AeadAlgorithm.ChaCha20Poly1305 };
        var key = new byte[32];
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Encrypt(context, key, new byte[16], new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305), null, TestContext.Current.CancellationToken));
        Assert.SkipUnless(CliSandbox.ChaChaSupported, "ChaCha20-Poly1305 is not supported on this platform; the decrypt half is not exercised.");
        var container = DclContainer.Encrypt(key, new byte[16], new EncryptionOptions(DclMode.AeadOnly, AeadAlgorithm.ChaCha20Poly1305), TestContext.Current.CancellationToken);
        Assert.Throws<PlatformNotSupportedException>(() => ContainerCore.Decrypt(context, key, container, DecryptionPolicy.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Inspect_without_a_key_reads_the_header_only_and_never_opens_a_key()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("in.txt"), "hello");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("e.dcl"), "--mode", "aead").Code);
        File.Delete(key);
        var r = sb.Run("inspect", "--in", sb.P("e.dcl"));
        Assert.Equal(0, r.Code);
        Assert.Contains("payload_length: 5", r.Out, StringComparison.Ordinal);
        Assert.Contains("file_length: 117", r.Out, StringComparison.Ordinal);
        Assert.Equal(3, sb.Run("inspect", "--in", sb.P("in.txt")).Code);
    }

    [Fact]
    public void Profile_summary_is_public_information_and_decodable_text()
    {
        using var sb = new CliSandbox();
        Assert.Equal(0, sb.Run("profile", "--out", sb.P("p.txt")).Code);
        var text = File.ReadAllText(sb.P("p.txt"));
        Assert.Contains("generator_version: 4", text, StringComparison.Ordinal);
        Assert.Contains("rounds: 8", text, StringComparison.Ordinal);
        Assert.Contains("transformations: 40", text, StringComparison.Ordinal);
        Assert.Matches("seed_hex: [0-9a-f]{64}", text);
        Assert.Matches("fingerprint_sha256: [0-9a-f]{64}", text);
    }

    [Fact]
    public void Platform_report_states_the_measured_support()
    {
        using var sb = new CliSandbox();
        var r = sb.Run("platform");
        Assert.Equal(0, r.Code);
        Assert.Contains($"AesGcm.IsSupported: {System.Security.Cryptography.AesGcm.IsSupported}", r.Out, StringComparison.Ordinal);
        Assert.Contains($"ChaCha20Poly1305.IsSupported: {System.Security.Cryptography.ChaCha20Poly1305.IsSupported}", r.Out, StringComparison.Ordinal);
    }
}
