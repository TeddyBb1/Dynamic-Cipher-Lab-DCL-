using System.Security.AccessControl;
using System.Security.Principal;
using DCL.Cli;
using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>M08: help, inspect, defaults, atomic publication, key files on file systems without access control, inputs that change size.</summary>
[Collection("CliOutputWriter")]
public sealed class CliM08Tests
{
    private static readonly string[] Commands = ["keygen", "encrypt", "decrypt", "verify", "inspect", "profile", "platform"];

    private static (CliSandbox Sandbox, string Key, string Container) Prepare(string mode = "aead")
    {
        var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllText(sb.P("secret-name.txt"), "content");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("secret-name.txt"), "--out", sb.P("c.dcl"), "--mode", mode).Code);
        return (sb, key, sb.P("c.dcl"));
    }

    // ---- help and arguments ----

    [Fact]
    public void Every_command_has_help_reachable_in_three_ways_with_exit_0_on_stdout()
    {
        using var sb = new CliSandbox();
        var general = sb.Run("help");
        foreach (var command in Commands)
        {
            Assert.Contains("  " + command, general.Out, StringComparison.Ordinal);
            var texts = new[] { sb.Run("help", command), sb.Run(command, "--help"), sb.Run(command, "-h") };
            Assert.All(texts, t => Assert.Equal(0, t.Code));
            Assert.All(texts, t => Assert.Empty(t.Err));
            Assert.StartsWith("usage: dcl " + command, texts[0].Out, StringComparison.Ordinal);
            Assert.Single(texts.Select(t => t.Out).Distinct());
        }

        Assert.Equal(2, sb.Run("help", "nonsense").Code);
        var version = sb.Run("--version");
        Assert.Equal(0, version.Code);
        Assert.Contains("container format 1", version.Out, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("keygen --out o --allow-unprotected --allow-unprotected")]
    [InlineData("keygen --allow-unprotected")]
    [InlineData("encrypt --allow-unprotected --key k --in i --out o")]
    [InlineData("inspect")]
    [InlineData("inspect --in i --in i")]
    [InlineData("info --in i")]
    [InlineData("encrypt --key k --in i --out o extra")]
    public void Invalid_arguments_exit_2_with_a_pointer_to_help_or_the_option(string line)
    {
        using var sb = new CliSandbox();
        var r = sb.Run(line.Split(' ').Select(a => a.Length == 1 ? sb.P(a) : a).ToArray());
        Assert.Equal(2, r.Code);
        Assert.Matches("dcl help|given twice", r.Err);
        Assert.Empty(sb.Files(sb.Root));
    }

    // ---- default mode and inspect ----

    [Fact]
    public void The_default_mode_is_standard_AEAD_and_the_experimental_mode_is_announced()
    {
        var (sb, key, container) = Prepare();
        using (sb)
        {
            Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("secret-name.txt"), "--out", sb.P("d.dcl")).Code);
            Assert.Equal(DclMode.AeadOnly, DclContainer.ReadHeader(File.ReadAllBytes(sb.P("d.dcl")), new FileInfo(sb.P("d.dcl")).Length).Mode);
            Assert.Contains("mode: 1 (standard AEAD only)", sb.Run("inspect", "--in", container).Out, StringComparison.Ordinal);
            var experimental = sb.Run("encrypt", "--key", key, "--in", sb.P("secret-name.txt"), "--out", sb.P("e.dcl"), "--mode", "dcl");
            Assert.Contains("experimental and adds no security", experimental.Out, StringComparison.Ordinal);
            Assert.Contains("EXPERIMENTAL", sb.Run("inspect", "--in", sb.P("e.dcl")).Out, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("aead")]
    [InlineData("dcl")]
    public void Inspect_separates_unauthenticated_metadata_from_authenticated_information(string mode)
    {
        var (sb, key, container) = Prepare(mode);
        using (sb)
        {
            var open = sb.Run("inspect", "--in", container);
            Assert.Equal(0, open.Code);
            Assert.StartsWith("status: UNAUTHENTICATED", open.Out, StringComparison.Ordinal);
            Assert.Contains("authentication: not checked", open.Out, StringComparison.Ordinal);

            var verified = sb.Run("inspect", "--in", container, "--key", key);
            Assert.Equal(0, verified.Code);
            Assert.StartsWith("status: AUTHENTICATED", verified.Out, StringComparison.Ordinal);
            Assert.Contains("authentication: verified", verified.Out, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToHexStringLower(File.ReadAllBytes(key)), verified.Out + verified.Err, StringComparison.OrdinalIgnoreCase);

            // A forged salt is structurally fine: shown as unauthenticated without a key, refused with one.
            var forged = File.ReadAllBytes(container);
            forged[20] ^= 1;
            File.WriteAllBytes(sb.P("forged.dcl"), forged);
            Assert.StartsWith("status: UNAUTHENTICATED", sb.Run("inspect", "--in", sb.P("forged.dcl")).Out, StringComparison.Ordinal);
            var refused = sb.Run("inspect", "--in", sb.P("forged.dcl"), "--key", key);
            Assert.Equal(4, refused.Code);
            Assert.StartsWith("status: UNAUTHENTICATED", refused.Out, StringComparison.Ordinal);
            Assert.Contains("authentication: FAILED", refused.Out, StringComparison.Ordinal);
            Assert.DoesNotContain("verified", refused.Out, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_container_does_not_carry_the_file_name_path_or_user()
    {
        var (sb, _, container) = Prepare();
        using (sb)
        {
            var bytes = File.ReadAllBytes(container);
            foreach (var text in new[] { "secret-name", Environment.UserName, Path.GetFileName(sb.Root) })
            {
                Assert.True(bytes.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes(text)) < 0, text);
                Assert.True(bytes.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes(text)) < 0, text);
            }

            Assert.Equal(112 + 7, bytes.Length);
        }
    }

    [Fact]
    public void An_M07_DCLX_file_is_rejected_by_its_magic()
    {
        var (sb, key, container) = Prepare();
        using (sb)
        {
            var bytes = File.ReadAllBytes(container);
            bytes[3] = (byte)'X';
            File.WriteAllBytes(sb.P("old.dclx"), bytes);
            var r = sb.Run("decrypt", "--key", key, "--in", sb.P("old.dclx"), "--out", sb.P("o"));
            Assert.Equal(3, r.Code);
            Assert.Contains("Magic", r.Err, StringComparison.Ordinal);
        }
    }

    // ---- atomic publication ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Publish_never_replaces_an_existing_file_and_moves_the_content_otherwise(bool forceLink)
    {
        Assert.SkipWhen(forceLink && OperatingSystem.IsWindows(), "The link path exists on Unix only.");
        using var sb = new CliSandbox();
        var linkAttempted = false;
        FilePublisher.ForceLinkForTests = forceLink;
        try
        {
            File.WriteAllText(sb.P("t1"), "new");
            File.WriteAllText(sb.P("existing"), "precious");
            Assert.ThrowsAny<Exception>(() => FilePublisher.Publish(sb.P("t1"), sb.P("existing"), ref linkAttempted));
            Assert.Equal("precious", File.ReadAllText(sb.P("existing")));
            Assert.Equal("new", File.ReadAllText(sb.P("t1")));

            Assert.True(FilePublisher.Publish(sb.P("t1"), sb.P("fresh"), ref linkAttempted));
            Assert.Equal(forceLink, linkAttempted);
            Assert.Equal("new", File.ReadAllText(sb.P("fresh")));
            Assert.False(File.Exists(sb.P("t1")));
            Assert.ThrowsAny<IOException>(() => FilePublisher.Publish(sb.P("missing"), sb.P("fresh2"), ref linkAttempted));
            Assert.False(File.Exists(sb.P("fresh2")));
        }
        finally
        {
            FilePublisher.ForceLinkForTests = false;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Racing_publishers_have_exactly_one_winner(bool forceLink)
    {
        Assert.SkipWhen(forceLink && OperatingSystem.IsWindows(), "The link path exists on Unix only.");
        using var sb = new CliSandbox();
        const int Rounds = 200, Racers = 4;
        for (var round = 0; round < Rounds; round++)
        {
            var target = sb.P("target" + round);
            using var barrier = new Barrier(Racers);
            var won = new bool[Racers];
            var threads = Enumerable.Range(0, Racers).Select(i => new Thread(() =>
            {
                FilePublisher.ForceLinkForTests = forceLink; // per thread
                var temp = sb.P($"temp{round}-{i}");
                File.WriteAllText(temp, i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                barrier.SignalAndWait();
                try
                {
                    var linkAttempted = false;
                    FilePublisher.Publish(temp, target, ref linkAttempted);
                    won[i] = true;
                }
                catch (Exception ex) when (ex is IOException or CliException or UnauthorizedAccessException)
                {
                    // Lost the race.
                }
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => t.Join());
            Assert.Equal(1, won.Count(w => w));
            Assert.Equal(Array.IndexOf(won, true).ToString(System.Globalization.CultureInfo.InvariantCulture), File.ReadAllText(target));
        }
    }

    [Fact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void On_unix_decrypted_files_are_owner_only_and_a_dangling_symlink_counts_as_an_existing_output()
    {
        Assert.SkipUnless(!OperatingSystem.IsWindows(), "Unix modes and symbolic links.");
        var (sb, key, container) = Prepare();
        using (sb)
        {
            Assert.Equal(0, sb.Run("decrypt", "--key", key, "--in", container, "--out", sb.P("plain")).Code);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(sb.P("plain")));
            File.CreateSymbolicLink(sb.P("link"), sb.P("nowhere"));
            Assert.Equal(5, sb.Run("decrypt", "--key", key, "--in", container, "--out", sb.P("link")).Code);
            Assert.Equal(5, sb.Run("keygen", "--out", sb.P("link")).Code);
            Assert.False(File.Exists(sb.P("nowhere")));
            Assert.Empty(Directory.GetFiles(sb.Root, ".dcl-*"));

            // Device-like names and colons in the directories above the output are ordinary names here.
            var dir = sb.Dir("aux:1");
            Assert.Equal(0, sb.Run("decrypt", "--key", key, "--in", container, "--out", Path.Combine(dir, "p")).Code);
            Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", Path.Combine(dir, "p"), "--out", Path.Combine(dir, "p.dcl")).Code);
        }
    }

    [Fact]
    public void A_link_that_succeeded_but_was_reported_as_failed_never_destroys_the_published_output()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The link path exists on Unix only.");
        using var sb = new CliSandbox();
        FilePublisher.ForceLinkForTests = FilePublisher.MisreportLinkForTests = true;
        try
        {
            Assert.Equal(5, Assert.Throws<CliException>(() => OutputWriter.WriteNew(sb.P("out"), "content"u8, null)).ExitCode);
        }
        finally
        {
            FilePublisher.ForceLinkForTests = FilePublisher.MisreportLinkForTests = false;
        }

        Assert.Equal("content", File.ReadAllText(sb.P("out")));
        Assert.Single(sb.Files(sb.Root)); // the temporary name is gone
    }

    // ---- exit codes and signals (review findings 2 to 6 and 8) ----

    private sealed class FullConsole : StringWriter
    {
        public override void WriteLine(string? value) => throw new IOException("No space left on device");
    }

    [Fact]
    public void A_console_that_cannot_be_written_does_not_change_the_result_of_a_finished_command()
    {
        var (sb, key, container) = Prepare("dcl");
        using (sb)
        {
            int Run(params string[] args) => CliApp.Run(args, new FullConsole(), new FullConsole());
            Assert.Equal(0, Run("keygen", "--out", sb.P("k9")));
            Assert.Equal(0, Run("encrypt", "--key", key, "--in", sb.P("secret-name.txt"), "--out", sb.P("9.dcl"), "--mode", "dcl"));
            Assert.Equal(0, Run("decrypt", "--key", key, "--in", container, "--out", sb.P("9.txt")));
            Assert.Equal(0, Run("verify", "--key", key, "--in", container));
            Assert.Equal(4, Run("verify", "--key", sb.P("k9"), "--in", container));
            Assert.Equal(5, Run("decrypt", "--key", key, "--in", container, "--out", sb.P("9.txt")));
            Assert.Equal(5, Run("inspect", "--in", container)); // here the text is the result
        }
    }

    [Fact]
    public void Out_of_memory_is_a_reported_error_and_leaves_no_output()
    {
        var (sb, key, container) = Prepare();
        using (sb)
        {
            var error = new StringWriter();
            Assert.Equal(5, CliApp.Run(["decrypt", "--key", key, "--in", container, "--out", sb.P("o")], new StringWriter(), error, _ => throw new OutOfMemoryException(), null));
            Assert.Contains("not enough memory", error.ToString(), StringComparison.Ordinal);
            Assert.False(File.Exists(sb.P("o")));
        }
    }

    [Fact]
    public void A_wrong_key_file_is_a_usage_error_even_for_a_malformed_container_and_the_header_decides_before_the_size()
    {
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("short"), "abc");
        using (var big = File.Create(sb.P("big")))
        {
            big.SetLength(ContainerLimits.MaxContainerLength + 1); // zeros: not a container, and too long
        }

        var key = sb.NewKey();
        foreach (var command in new[] { "decrypt", "verify", "inspect" })
        {
            string[] tail = command == "decrypt" ? ["--out", sb.P("o")] : [];
            Assert.Equal(2, sb.Run([command, "--key", sb.P("short"), "--in", sb.P("big"), .. tail]).Code);
            var r = sb.Run([command, "--key", key, "--in", sb.P("big"), .. tail]);
            Assert.Equal(3, r.Code);
            Assert.Contains("Magic", r.Err, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Profile_and_platform_reports_are_written_under_the_cancel_guard()
    {
        using var sb = new CliSandbox();
        foreach (var command in new[] { "profile", "platform" })
        {
            var active = 0;
            var hooks = new WriteHooks { AfterTempWritten = _ => active = CancelGuard.ActiveOnThisThread };
            Assert.Equal(0, CliApp.Run([command, "--out", sb.P(command)], new StringWriter(), new StringWriter(), null, hooks));
            Assert.Equal(1, active);
        }

        Assert.Equal(0, CancelGuard.ActiveOnThisThread);
    }

    [Fact]
    public void A_cancel_request_during_keygen_removes_the_file_and_a_later_one_does_not_report_a_finished_key_as_cancelled()
    {
        using var sb = new CliSandbox();
        Thread? canceller = null;
        var active = 0;
        KeyFiles.CheckForTests = _ =>
        {
            active = CancelGuard.ActiveOnThisThread;
            canceller = new Thread(() => OutputWriter.AbortPending());
            canceller.Start();
            Assert.True(SpinWait.SpinUntil(() => OutputWriter.PendingCancelRequested, TimeSpan.FromSeconds(10)));
            return true;
        };
        try
        {
            OutputWriter.ReopenForTests();
            Assert.Equal(130, sb.Run("keygen", "--out", sb.P("k")).Code);
        }
        finally
        {
            KeyFiles.CheckForTests = null;
        }

        canceller!.Join();
        Assert.Equal(1, active);
        Assert.Empty(sb.Files(sb.Root));
        Assert.False(OutputWriter.AbortPending()); // nothing pending any more

        Assert.Equal(0, sb.Run("keygen", "--out", sb.P("k")).Code);
        Assert.True(OutputWriter.Published); // the signal handler exits 0 from here on
    }

    // ---- D-11: decrypted data is owner-only from the first byte ----

    private static bool OwnerOnlyNow(string path) => OperatingSystem.IsWindows()
        ? KeyFiles.GrantsOnly(new FileInfo(path).GetAccessControl(AccessControlSections.Access), WindowsIdentity.GetCurrent().User!)
        : KeyFiles.IsOwnerOnly(File.GetUnixFileMode(path));

    [Fact]
    public void D11_the_decrypted_temp_file_is_owner_only_before_the_first_byte_and_the_output_stays_owner_only()
    {
        var (sb, key, container) = Prepare("dcl");
        using (sb)
        {
            long lengthAtCheck = -1;
            string? temp = null;
            var tempOwnerOnly = false;
            KeyFiles.CheckForTests = s =>
            {
                lengthAtCheck = s.Length;
                temp = s.Name;
                tempOwnerOnly = OperatingSystem.IsWindows() // what the file really has, read through the handle
                    ? KeyFiles.GrantsOnly(s.GetAccessControl(), WindowsIdentity.GetCurrent().User!)
                    : KeyFiles.IsOwnerOnly(File.GetUnixFileMode(s.SafeFileHandle));
                return tempOwnerOnly;
            };
            try
            {
                Assert.Equal(0, sb.Run("decrypt", "--key", key, "--in", container, "--out", sb.P("plain.txt")).Code);
            }
            finally
            {
                KeyFiles.CheckForTests = null;
            }

            Assert.Equal(0, lengthAtCheck);
            Assert.True(tempOwnerOnly);
            Assert.False(File.Exists(temp));
            Assert.True(OwnerOnlyNow(sb.P("plain.txt")));
            Assert.Equal("content", File.ReadAllText(sb.P("plain.txt")));
            Assert.False(OwnerOnlyNow(container) && OperatingSystem.IsWindows()); // the ciphertext keeps the directory's ACL
        }
    }

    [Fact]
    public void D11_a_file_system_that_ignores_permissions_gets_no_decrypted_byte_unless_the_risk_is_accepted()
    {
        var (sb, key, container) = Prepare();
        using (sb)
        {
            var before = sb.Files(sb.Root);
            KeyFiles.CheckForTests = _ => false;
            try
            {
                var refused = sb.Run("decrypt", "--key", key, "--in", container, "--out", sb.P("plain.txt"));
                Assert.Equal(5, refused.Code);
                Assert.Contains("--allow-unprotected", refused.Err, StringComparison.Ordinal);
                Assert.Equal(before, sb.Files(sb.Root)); // no output and no temp file

                var accepted = sb.Run("decrypt", "--key", key, "--in", container, "--out", sb.P("plain.txt"), "--allow-unprotected");
                Assert.Equal(0, accepted.Code);
                Assert.Contains("does not restrict the decrypted file", accepted.Err, StringComparison.Ordinal);
                Assert.Equal("content", File.ReadAllText(sb.P("plain.txt")));
            }
            finally
            {
                KeyFiles.CheckForTests = null;
            }
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void D11_cancellation_and_failure_of_an_owner_only_write_leave_nothing(bool cancel)
    {
        var (sb, key, container) = Prepare();
        using (sb)
        {
            var before = sb.Files(sb.Root);
            Thread? canceller = null;
            var hooks = new WriteHooks
            {
                AfterTempWritten = temp =>
                {
                    Assert.True(OwnerOnlyNow(temp));
                    if (!cancel)
                    {
                        throw new IOException("simulated disk failure");
                    }

                    canceller = new Thread(() => OutputWriter.AbortPending());
                    canceller.Start();
                    Assert.True(SpinWait.SpinUntil(() => OutputWriter.PendingCancelRequested, TimeSpan.FromSeconds(10)));
                },
            };
            var r = sb.Run(null, hooks, "decrypt", "--key", key, "--in", container, "--out", sb.P("plain.txt"));
            canceller?.Join();
            Assert.Equal(cancel ? 130 : 5, r.Code);
            Assert.Equal(before, sb.Files(sb.Root));
        }
    }

    // ---- inputs ----

    [Fact]
    public void A_pseudo_file_that_reports_length_zero_but_delivers_data_is_refused()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "/proc and /dev/zero.");
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        foreach (var input in new[] { "/proc/version", "/dev/zero" })
        {
            var r = sb.Run("encrypt", "--key", key, "--in", input, "--out", sb.P("o.dcl"));
            Assert.True(r.Code is 2 or 5, $"{input}: {r.Code}");
            Assert.False(File.Exists(sb.P("o.dcl")));
        }
    }

    // ---- key files ----

    [Fact]
    public void Keygen_fails_closed_when_the_file_system_ignores_permissions_unless_explicitly_allowed()
    {
        using var sb = new CliSandbox();
        long lengthAtCheck = -1;
        KeyFiles.CheckForTests = stream =>
        {
            lengthAtCheck = stream.Length;
            return false;
        };
        try
        {
            var refused = sb.Run("keygen", "--out", sb.P("k"));
            Assert.Equal(5, refused.Code);
            Assert.Equal(0, lengthAtCheck); // the check runs before any key byte is written
            Assert.Contains("--allow-unprotected", refused.Err, StringComparison.Ordinal);
            Assert.Empty(sb.Files(sb.Root));

            var allowed = sb.Run("keygen", "--out", sb.P("k"), "--allow-unprotected");
            Assert.Equal(0, allowed.Code);
            Assert.Contains("warning", allowed.Err, StringComparison.Ordinal);
            Assert.Equal(32, new FileInfo(sb.P("k")).Length);
        }
        finally
        {
            KeyFiles.CheckForTests = null;
        }

        Assert.Empty(sb.Run("keygen", "--out", sb.P("k2")).Err);
    }

    [Fact]
    public void Racing_keygen_calls_on_one_path_have_exactly_one_winner_and_never_replace_its_key()
    {
        using var sb = new CliSandbox();
        for (var round = 0; round < 100; round++)
        {
            var path = sb.P("k" + round);
            using var barrier = new Barrier(4);
            var wins = 0;
            var threads = Enumerable.Range(0, 4).Select(_ => new Thread(() =>
            {
                barrier.SignalAndWait();
                try
                {
                    KeyFiles.Create(path, allowUnprotected: false);
                    Interlocked.Increment(ref wins);
                }
                catch (Exception ex) when (ex is IOException or CliException or UnauthorizedAccessException)
                {
                    // Lost the race.
                }
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => t.Join());
            Assert.Equal(1, wins);
            Assert.Equal(32, new FileInfo(path).Length);
        }
    }

    [Fact]
    public void An_existing_output_is_reported_before_the_key_or_the_input_is_opened()
    {
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("out"), "precious");
        foreach (var command in new[] { "encrypt", "decrypt" })
        {
            var r = sb.Run(command, "--key", sb.P("no-key"), "--in", sb.P("no-input"), "--out", sb.P("out"));
            Assert.Equal(5, r.Code);
            Assert.Contains("already exists", r.Err, StringComparison.Ordinal);
        }

        Assert.Equal("precious", File.ReadAllText(sb.P("out")));
    }

    [Fact]
    public void Unix_modes_with_any_group_or_other_bit_are_not_owner_only()
    {
        Assert.True(KeyFiles.IsOwnerOnly(UnixFileMode.UserRead | UnixFileMode.UserWrite));
        foreach (var bit in new[] { UnixFileMode.GroupRead, UnixFileMode.GroupWrite, UnixFileMode.GroupExecute, UnixFileMode.OtherRead, UnixFileMode.OtherWrite, UnixFileMode.OtherExecute })
        {
            Assert.False(KeyFiles.IsOwnerOnly(UnixFileMode.UserRead | UnixFileMode.UserWrite | bit), bit.ToString());
        }
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void Windows_ACLs_that_are_missing_inherited_or_shared_are_not_owner_only()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACLs.");
        var me = WindowsIdentity.GetCurrent().User!;
        FileSecurity Sddl(string dacl)
        {
            var s = new FileSecurity();
            s.SetSecurityDescriptorSddlForm(dacl, AccessControlSections.Access);
            return s;
        }

        Assert.True(KeyFiles.GrantsOnly(Sddl($"D:P(A;;FA;;;{me})"), me));
        Assert.False(KeyFiles.GrantsOnly(Sddl("D:NO_ACCESS_CONTROL"), me)); // the null DACL a FAT volume reports: everyone has access
        Assert.False(KeyFiles.GrantsOnly(Sddl($"D:(A;;FA;;;{me})"), me)); // not protected: inherits
        Assert.False(KeyFiles.GrantsOnly(Sddl($"D:P(A;;FA;;;{me})(A;;FR;;;WD)"), me));
        Assert.False(KeyFiles.GrantsOnly(Sddl("D:P"), me)); // nobody has access: not what was requested
    }
}
