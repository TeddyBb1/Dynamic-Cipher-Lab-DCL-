using System.Security.AccessControl;
using System.Security.Principal;
using DCL.Cli;
using DCL.Cryptography.Encryption;

namespace DCL.Cryptography.Tests.Cli;

/// <summary>Hardening of the CLI file handling: output path validation (NTFS streams, devices), single-handle writes, temp files, input kinds, key file hints and format-before-platform ordering.</summary>
[Collection("CliOutputWriter")] // OutputWriter has process-wide state (one pending write, the Ctrl+C close flag)
public sealed class CliHardeningTests
{
    private static readonly byte[] Marker = System.Text.Encoding.ASCII.GetBytes("HARDENING-MARKER-0123456789-ABCDEFGHIJKLMNOP");

    private static string[] WritingCommand(string command, string key, string input, string container, string output) => command switch
    {
        "keygen" => ["keygen", "--out", output],
        "encrypt" => ["encrypt", "--key", key, "--in", input, "--out", output, "--mode", "dcl"],
        "decrypt" => ["decrypt", "--key", key, "--in", container, "--out", output],
        "profile" => ["profile", "--out", output],
        "platform" => ["platform", "--out", output],
        _ => throw new ArgumentOutOfRangeException(nameof(command)),
    };

    private static (CliSandbox Sandbox, string Key, string Input, string Container) Prepare()
    {
        var sb = new CliSandbox();
        var key = sb.NewKey();
        var input = sb.P("in.bin");
        File.WriteAllBytes(input, Marker);
        var container = sb.P("e.dcl");
        Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", input, "--out", container).Code);
        return (sb, key, input, container);
    }

    private static string Sddl(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return string.Empty;
        }

        const AccessControlSections Sections = AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group;
        return new FileInfo(path).GetAccessControl(Sections).GetSecurityDescriptorSddlForm(Sections);
    }

    // ---- Major 1: output path validation --------------------------------------------------------------------

    [Theory]
    [InlineData("keygen")]
    [InlineData("encrypt")]
    [InlineData("decrypt")]
    [InlineData("profile")]
    [InlineData("platform")]
    public void An_alternate_data_stream_output_never_modifies_an_existing_companion_file(string command)
    {
        var (sb, key, input, container) = Prepare();
        using (sb)
        {
            var companion = sb.P("existing.txt");
            File.WriteAllText(companion, "precious companion");
            File.SetLastWriteTimeUtc(companion, new DateTime(2021, 5, 6, 7, 8, 9, DateTimeKind.Utc));
            var bytes = File.ReadAllBytes(companion);
            var stamp = File.GetLastWriteTimeUtc(companion);
            var sddl = Sddl(companion);
            var before = CliSandbox.Snapshot(sb.Root);

            foreach (var target in new[] { companion + ":ads", companion + "::$DATA", companion + ":ads:$DATA", sb.P("fresh:stream"), companion + ":", OperatingSystem.IsWindows() ? sb.P("dir:x", "o.bin") : sb.P("d:x") })
            {
                var r = sb.Run(WritingCommand(command, key, input, container, target));
                Assert.True(r.Code == 2, $"{command} {target}: exit {r.Code}");
                Assert.Contains("':'", r.Err, StringComparison.Ordinal);
            }

            Assert.Equal(bytes, File.ReadAllBytes(companion));
            Assert.Equal(stamp, File.GetLastWriteTimeUtc(companion));
            Assert.Equal(sddl, Sddl(companion));
            Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
            if (OperatingSystem.IsWindows())
            {
                // The stream must not exist either (a stream written to a leftover handle would show up here).
                Assert.False(File.Exists(companion + ":ads"));
            }
        }
    }

    [Theory]
    [InlineData("keygen")]
    [InlineData("encrypt")]
    [InlineData("decrypt")]
    [InlineData("profile")]
    [InlineData("platform")]
    public void Device_names_and_device_namespaces_are_refused_as_output(string command)
    {
        var (sb, key, input, container) = Prepare();
        using (sb)
        {
            var cwdBefore = CliSandbox.Snapshot(Directory.GetCurrentDirectory());
            var before = CliSandbox.Snapshot(sb.Root);
            string[] targets =
            [
                "NUL", "nul", "CON", "PRN", "AUX", "COM1", "com9", "LPT1", "lpt9", "nul.txt", "COM1.dcl", "aux.tar.gz", "CONIN$", "NUL .txt", "con.",
                sb.P("NUL"), sb.P("COM3.bin"), sb.P("sub", "CON"),
                @"\\.\NUL", @"\\.\C:\x", @"\\.\pipe\dcl", @"\\?\C:\Windows\x.bin", "//./nul", "//?/C:/x",
            ];
            foreach (var target in targets)
            {
                var r = sb.Run(WritingCommand(command, key, input, container, target));
                Assert.True(r.Code == 2, $"{command} '{target}': exit {r.Code} {r.Err}");
            }

            Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
            Assert.Equal(cwdBefore, CliSandbox.Snapshot(Directory.GetCurrentDirectory()));
        }
    }

    [Theory]
    [InlineData("name?.bin")]
    [InlineData("na*me.bin")]
    [InlineData("a<b.bin")]
    [InlineData("a|b.bin")]
    [InlineData("a\"b.bin")]
    [InlineData("trailing.")]
    [InlineData("trailing ")]
    public void Invalid_file_name_characters_and_silently_rewritten_names_are_refused(string name)
    {
        using var sb = new CliSandbox();
        var before = CliSandbox.Snapshot(sb.Root);
        var r = sb.Run("profile", "--out", Path.Combine(sb.Root, name));
        Assert.Equal(2, r.Code);
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
    }

    [Fact]
    public void The_reserved_name_rule_matches_devices_and_not_look_alikes()
    {
        foreach (var yes in new[] { "CON", "con", "Nul.x", "COM1", "lpt9.txt", "aux.", "PRN ", "CONOUT$" })
        {
            Assert.True(PathGuard.IsReservedDeviceName(yes), yes);
        }

        foreach (var no in new[] { "console", "COM0", "COM10", "LPT", "nullable.txt", "xcon", "a.nul", "COMX", "key.bin" })
        {
            Assert.False(PathGuard.IsReservedDeviceName(no), no);
        }
    }

    [Fact]
    public void A_file_name_at_the_limit_works_and_a_longer_one_is_refused_with_exit_2_and_a_clear_message()
    {
        using var sb = new CliSandbox();
        var ok = new string('a', 251) + ".txt"; // 255 characters
        var r = sb.Run("profile", "--out", Path.Combine(sb.Root, ok));
        Assert.True(r.Code == 0, r.Err);
        Assert.True(File.Exists(Path.Combine(sb.Root, ok)));
        Assert.Single(sb.Files(sb.Root)); // no temp file left; the temp name does not depend on the destination name

        var tooLong = new string('b', 252) + ".txt"; // 256
        var before = CliSandbox.Snapshot(sb.Root);
        var refused = sb.Run("profile", "--out", Path.Combine(sb.Root, tooLong));
        Assert.Equal(2, refused.Code);
        Assert.Contains("longer than 255", refused.Err, StringComparison.Ordinal);
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
    }

    // ---- Minor 2, 3, 4: handle, disposal, temp attributes, Ctrl+C -----------------------------------------------

    [Fact]
    public void The_temp_file_is_short_hidden_and_temporary_while_written_and_the_final_file_is_neither()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllBytes(sb.P("m.bin"), Marker);
        var longName = new string('c', 240) + ".dcl";
        string? tempName = null;
        FileAttributes? tempAttributes = null;
        var hooks = new WriteHooks
        {
            AfterTempWritten = temp =>
            {
                tempName = Path.GetFileName(temp);
                tempAttributes = File.GetAttributes(temp);
            },
        };
        var r = sb.Run(null, hooks, "encrypt", "--key", key, "--in", sb.P("m.bin"), "--out", sb.P(longName));
        Assert.True(r.Code == 0, r.Err);
        Assert.Matches(@"^\.dcl-[0-9a-f]{16}\.tmp$", tempName!);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(tempAttributes!.Value.HasFlag(FileAttributes.Hidden) && tempAttributes.Value.HasFlag(FileAttributes.Temporary), tempAttributes.ToString());
            var finalAttributes = File.GetAttributes(sb.P(longName));
            Assert.False(finalAttributes.HasFlag(FileAttributes.Hidden) || finalAttributes.HasFlag(FileAttributes.Temporary), finalAttributes.ToString());
        }

        Assert.False(File.Exists(Path.Combine(sb.Root, tempName!)));
    }

    private sealed class ThrowingDisposeStream(string path) : FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Delete, 1)
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                throw new IOException("simulated failure while closing");
            }
        }
    }

    [Fact]
    public void A_failing_close_does_not_prevent_the_scrub_and_delete_and_the_scrub_uses_the_open_handle()
    {
        using var sb = new CliSandbox();
        var path = sb.P("victim.tmp");
        var stream = new ThrowingDisposeStream(path);
        stream.Write(Marker);
        stream.Flush(true);
        byte[]? seenBeforeDelete = null;
        OutputWriter.Discard(stream, path, Marker.Length, new WriteHooks { BeforeDelete = p => seenBeforeDelete = File.ReadAllBytes(p) });
        Assert.False(File.Exists(path));
        Assert.NotNull(seenBeforeDelete); // the scrub ran and the file was zero-filled before the delete even though Dispose threw
        Assert.Equal(Marker.Length, seenBeforeDelete!.Length);
        Assert.All(seenBeforeDelete, b => Assert.Equal(0, b));
    }

    [Fact]
    public void A_cancel_request_during_the_write_scrubs_and_removes_the_temp_file_and_creates_no_output()
    {
        using var sb = new CliSandbox();
        var key = sb.NewKey();
        File.WriteAllBytes(sb.P("m.bin"), Marker);
        var guardsDuring = -1;
        Thread? abort = null;
        var aborted = false;
        string? tempPath = null;
        byte[]? scrubbed = null;
        var hooks = new WriteHooks
        {
            AfterTempWritten = temp =>
            {
                guardsDuring = CancelGuard.ActiveOnThisThread;
                tempPath = temp;
                abort = new Thread(() => aborted = OutputWriter.AbortPending()); // what the Ctrl+C handler does, on ANOTHER thread (review F2)
                abort.Start();
                Assert.True(SpinWait.SpinUntil(() => OutputWriter.PendingCancelRequested, TimeSpan.FromSeconds(10)));
            },
            BeforeDelete = temp => scrubbed = File.ReadAllBytes(temp),
        };
        var before = CliSandbox.Snapshot(sb.Root);
        var r = sb.Run(null, hooks, "encrypt", "--key", key, "--in", sb.P("m.bin"), "--out", sb.P("o.dcl"));
        Assert.Equal(1, guardsDuring); // the cancel handler is registered for the duration of encrypt
        Assert.Equal(0, CancelGuard.ActiveOnThisThread); // and removed afterwards
        Assert.NotNull(abort);
        Assert.True(abort!.Join(TimeSpan.FromSeconds(10)));
        Assert.True(aborted); // a write was pending, and the handler returned only after it was cleaned up
        Assert.False(File.Exists(tempPath));
        Assert.NotNull(scrubbed);
        Assert.All(scrubbed!, b => Assert.Equal(0, b));
        Assert.Equal(CliApp.Cancelled, r.Code); // a cancelled write is reported as 130 by the main thread too (review F2b: no 5-or-130 race)
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        Assert.False(OutputWriter.AbortPending()); // nothing pending afterwards
    }

    [Fact]
    public void A_cancel_between_chunks_stops_the_write_scrubs_only_the_written_bytes_and_leaves_nothing()
    {
        using var sb = new CliSandbox();
        var data = new byte[(3 * 64 * 1024) + 5];
        Array.Fill(data, (byte)0xA5);
        Thread? abort = null;
        var aborted = false;
        var tempGoneWhenAbortReturned = false;
        var chunks = 0;
        byte[]? scrubbed = null;
        var hooks = new WriteHooks
        {
            AfterChunk = _ =>
            {
                if (++chunks == 1)
                {
                    abort = new Thread(() =>
                    {
                        aborted = OutputWriter.AbortPending();
                        tempGoneWhenAbortReturned = Directory.GetFiles(sb.Root, ".dcl-*.tmp", SearchOption.AllDirectories).Length == 0; // the handler returns only after the scrub
                    });
                    abort.Start();
                    Assert.True(SpinWait.SpinUntil(() => OutputWriter.PendingCancelRequested, TimeSpan.FromSeconds(10)));
                    Thread.Sleep(200); // give a handler that does not wait the time to return early (it would then see the temp file)
                }
            },
            AfterTempWritten = _ => Assert.Fail("the write must stop before it completes"),
            BeforeDelete = temp => scrubbed = File.ReadAllBytes(temp),
        };
        var before = CliSandbox.Snapshot(sb.Root);
        var ex = Assert.Throws<CliException>(() => OutputWriter.WriteNew(sb.P("big.bin"), data, hooks));
        Assert.Equal(CliApp.Cancelled, ex.ExitCode);
        Assert.Equal(1, chunks); // the per-chunk check stopped the loop after the first chunk
        Assert.True(abort!.Join(TimeSpan.FromSeconds(10)));
        Assert.True(aborted);
        Assert.True(tempGoneWhenAbortReturned);
        Assert.NotNull(scrubbed);
        Assert.Equal(64 * 1024, scrubbed!.Length);
        Assert.All(scrubbed, b => Assert.Equal(0, b));
        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
    }

    [Fact]
    public void After_CloseForCancel_no_new_output_or_temp_file_is_created()
    {
        using var sb = new CliSandbox();
        var before = CliSandbox.Snapshot(sb.Root);
        OutputWriter.CloseForCancel();
        try
        {
            var ex = Assert.Throws<CliException>(() => OutputWriter.WriteNew(sb.P("late.bin"), Marker, null));
            Assert.Equal(CliApp.Cancelled, ex.ExitCode);
        }
        finally
        {
            OutputWriter.ReopenForTests();
        }

        Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        Assert.False(OutputWriter.AbortPending());
    }

    [Fact]
    public void A_cancel_requested_after_the_final_move_keeps_the_complete_output()
    {
        using var sb = new CliSandbox();
        OutputWriter.WriteNew(sb.P("done.bin"), Marker, null);
        Assert.False(OutputWriter.AbortPending()); // nothing pending once the move happened
        Assert.Equal(Marker, File.ReadAllBytes(sb.P("done.bin")));
        Assert.Empty(Directory.GetFiles(sb.Root, ".dcl-*.tmp", SearchOption.AllDirectories));
    }

    [Fact]
    public void The_cancel_handler_is_registered_for_decrypt_too_and_removed_after_failures()
    {
        var (sb, key, _, container) = Prepare();
        using (sb)
        {
            var seen = -1;
            var hooks = new WriteHooks { AfterTempWritten = _ => seen = CancelGuard.ActiveOnThisThread };
            Assert.Equal(0, sb.Run(null, hooks, "decrypt", "--key", key, "--in", container, "--out", sb.P("d.bin")).Code);
            Assert.Equal(1, seen);
            Assert.Equal(4, sb.Run("decrypt", "--key", sb.NewKey("other"), "--in", container, "--out", sb.P("x.bin")).Code);
            Assert.Equal(0, CancelGuard.ActiveOnThisThread);
        }
    }

    // ---- Minor 5: inputs ------------------------------------------------------------------------------------

    [Theory]
    [InlineData("NUL")]
    [InlineData("nul.txt")]
    [InlineData("CON")]
    [InlineData("COM1")]
    [InlineData(@"\\.\NUL")]
    [InlineData("//./nul")]
    [InlineData("<dir>")]
    public void A_device_or_directory_as_input_or_key_gives_exit_2_and_a_clear_message(string input)
    {
        Assert.SkipWhen(!OperatingSystem.IsWindows() && !input.StartsWith('<') && !input.StartsWith('\\') && !input.StartsWith('/'), "NUL, CON and COM1 are ordinary file names on Unix.");
        var (sb, key, plain, container) = Prepare();
        using (sb)
        {
            var target = input == "<dir>" ? sb.Root : input;
            string[][] commands =
            [
                ["encrypt", "--key", key, "--in", target, "--out", sb.P("o1")],
                ["encrypt", "--key", target, "--in", plain, "--out", sb.P("o2")],
                ["decrypt", "--key", key, "--in", target, "--out", sb.P("o3")],
                ["decrypt", "--key", target, "--in", container, "--out", sb.P("o4")],
                ["verify", "--key", key, "--in", target],
                ["verify", "--key", target, "--in", container],
                ["inspect", "--in", target],
            ];
            var before = CliSandbox.Snapshot(sb.Root);
            foreach (var args in commands)
            {
                var r = sb.Run(args);
                Assert.True(r.Code == 2, $"{string.Join(' ', args.Take(1))} {args[^2]} {args[^1]}: exit {r.Code}: {r.Err}");
                Assert.DoesNotContain("NotSupported", r.Err, StringComparison.Ordinal);
                Assert.Matches("not a regular file|device|directory", r.Err);
            }

            Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
        }
    }

    // ---- Minor 6: key file confusion and permissions ------------------------------------------------------------

    [Fact]
    public void A_hex_or_text_key_file_gets_a_hint_without_echoing_any_of_its_bytes()
    {
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("in.txt"), "x");
        var hex = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var cases = new (string Name, string Content, string Expect)[]
        {
            ("hex64", hex, "64 hexadecimal characters"),
            ("hex64nl", hex + "\r\n", "64 hexadecimal characters"),
            ("text", "correct horse battery", "printable text"),
        };
        foreach (var (name, content, expect) in cases)
        {
            File.WriteAllText(sb.P(name), content);
            var r = sb.Run("encrypt", "--key", sb.P(name), "--in", sb.P("in.txt"), "--out", sb.P("o-" + name));
            Assert.Equal(2, r.Code);
            Assert.Contains(expect, r.Err, StringComparison.Ordinal);
            Assert.Contains("32 raw bytes", r.Err, StringComparison.Ordinal);
            Assert.Contains("keygen", r.Err, StringComparison.Ordinal);
            Assert.DoesNotContain(content.Trim(), r.Err + r.Out, StringComparison.Ordinal);
            Assert.DoesNotContain(hex[..16], r.Err + r.Out, StringComparison.Ordinal);
        }

        // Binary of the wrong size gets no text hint.
        File.WriteAllBytes(sb.P("bin33"), Enumerable.Range(0, 33).Select(i => (byte)(i + 200)).ToArray());
        var plain = sb.Run("encrypt", "--key", sb.P("bin33"), "--in", sb.P("in.txt"), "--out", sb.P("o-bin"));
        Assert.Equal(2, plain.Code);
        Assert.DoesNotContain("printable", plain.Err, StringComparison.Ordinal);
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void A_key_file_readable_by_other_accounts_triggers_a_warning_and_a_keygen_key_does_not()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACL check.");
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("in.txt"), "x");
        var key = sb.NewKey();
        var quiet = sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("a.dcl"));
        Assert.Equal(0, quiet.Code);
        Assert.DoesNotContain("warning", quiet.Err, StringComparison.Ordinal);

        var info = new FileInfo(key);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Read, AccessControlType.Allow));
        info.SetAccessControl(security);
        var loud = sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("b.dcl"));
        Assert.Equal(0, loud.Code);
        Assert.Contains("warning: the key file can be read by other accounts", loud.Err, StringComparison.Ordinal);
        var verify = sb.Run("verify", "--key", key, "--in", sb.P("b.dcl"));
        Assert.Equal(0, verify.Code);
        Assert.Contains("warning", verify.Err, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexStringLower(File.ReadAllBytes(key)), loud.Err + verify.Err, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void A_group_or_world_readable_key_file_triggers_a_warning_on_unix()
    {
        Assert.SkipUnless(!OperatingSystem.IsWindows(), "Unix file modes.");
        using var sb = new CliSandbox();
        File.WriteAllText(sb.P("in.txt"), "x");
        var key = sb.NewKey();
        Assert.DoesNotContain("warning", sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("a.dcl")).Err, StringComparison.Ordinal);
        File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Contains("warning", sb.Run("encrypt", "--key", key, "--in", sb.P("in.txt"), "--out", sb.P("b.dcl")).Err, StringComparison.Ordinal);
    }

    // ---- Minor 7: format first, platform second -----------------------------------------------------------------------

    [Fact]
    public void A_malformed_container_is_a_format_error_even_when_the_platform_supports_nothing()
    {
        var (sb, key, _, container) = Prepare();
        using (sb)
        {
            Func<AeadAlgorithm, bool> nothing = _ => false;
            var bytes = File.ReadAllBytes(container);
            var malformed = new Dictionary<string, byte[]>
            {
                ["truncated"] = bytes[..^1],
                ["magic"] = [.. bytes.Select((b, i) => i == 0 ? (byte)(b ^ 1) : b)],
                ["mode"] = [.. bytes.Select((b, i) => i == 6 ? (byte)7 : b)],
                ["undefined-aead"] = [.. bytes.Select((b, i) => i == 7 ? (byte)9 : b)],
                ["garbage"] = new byte[200],
            };
            foreach (var (name, content) in malformed)
            {
                File.WriteAllBytes(sb.P(name), content);
                Assert.True(sb.Run(nothing, null, "decrypt", "--key", key, "--in", sb.P(name), "--out", sb.P("o-" + name)).Code == 3, name + " decrypt");
                Assert.True(sb.Run(nothing, null, "verify", "--key", key, "--in", sb.P(name)).Code == 3, name + " verify");
            }

            // A well-formed container on a platform without its algorithm is still an IO/platform error (5).
            Assert.Equal(5, sb.Run(nothing, null, "decrypt", "--key", key, "--in", container, "--out", sb.P("o-ok")).Code);
            Assert.Equal(5, sb.Run(nothing, null, "verify", "--key", key, "--in", container).Code);
        }
    }

    // ---- Inspect agrees with the library's ContainerHeader.Parse ---------------------------------------------------

    [Fact]
    public void Inspect_and_verify_accept_and_reject_exactly_what_the_library_header_parser_does_for_every_mutated_header_byte()
    {
        var (sb, key, _, _) = Prepare();
        using (sb)
        {
            var originals = new List<byte[]>();
            foreach (var mode in new[] { "aead", "dcl" })
            {
                var path = sb.P("orig-" + mode + ".dcl");
                Assert.Equal(0, sb.Run("encrypt", "--key", key, "--in", sb.P("in.bin"), "--out", path, "--mode", mode).Code);
                originals.Add(File.ReadAllBytes(path));
            }

            var work = sb.P("work.dcl");
            var cases = 0;
            foreach (var original in originals)
            {
                var variants = new List<byte[]> { original };
                for (var i = 0; i < ContainerLimits.HeaderLength; i++)
                {
                    foreach (var mask in new byte[] { 0x01, 0x10, 0x80, 0xFF })
                    {
                        var copy = (byte[])original.Clone();
                        copy[i] ^= mask;
                        variants.Add(copy);
                    }
                }

                foreach (var length in new[] { 0, 1, 95, 96, 111, original.Length - 1 })
                {
                    variants.Add(original[..length]);
                }

                variants.Add([.. original, 0]);

                foreach (var variant in variants)
                {
                    File.WriteAllBytes(work, variant);
                    string? libraryReason = null;
                    try
                    {
                        _ = ContainerHeader.Parse(variant);
                    }
                    catch (ContainerFormatException ex)
                    {
                        libraryReason = ex.Reason.ToString();
                    }

                    var info = sb.Run("inspect", "--in", work);
                    var verify = sb.Run("verify", "--key", key, "--in", work);
                    if (libraryReason is null)
                    {
                        Assert.Equal(0, info.Code);
                        Assert.NotEqual(3, verify.Code);
                    }
                    else
                    {
                        Assert.Equal(3, info.Code);
                        Assert.Equal(3, verify.Code);
                        Assert.Contains(": " + libraryReason, info.Err, StringComparison.Ordinal);
                        Assert.Contains(": " + libraryReason, verify.Err, StringComparison.Ordinal);
                    }

                    cases++;
                }
            }

            Assert.True(cases > 700, cases.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    // ---- T1: failure after the output path was resolved -------------------------------------------------------------------

    [Fact]
    public void Failures_after_the_output_was_resolved_leave_the_whole_tree_byte_identical()
    {
        var (sb, key, input, container) = Prepare();
        using (sb)
        {
            File.WriteAllBytes(sb.P("short.key"), new byte[31]);
            Directory.CreateDirectory(sb.P("dest"));
            File.WriteAllText(sb.P("dest", "kept.txt"), "kept");
            var before = CliSandbox.Snapshot(sb.Root);
            var stamp = Directory.GetLastWriteTimeUtc(sb.P("dest"));

            // Each passes the output check (free path, existing directory) and then fails.
            Assert.Equal(5, sb.Run("encrypt", "--key", sb.P("nokey"), "--in", input, "--out", sb.P("dest", "o1")).Code);
            Assert.Equal(2, sb.Run("encrypt", "--key", sb.P("short.key"), "--in", input, "--out", sb.P("dest", "o2")).Code);
            Assert.Equal(5, sb.Run("encrypt", "--key", key, "--in", sb.P("nothing"), "--out", sb.P("dest", "o3")).Code);
            Assert.Equal(4, sb.Run("decrypt", "--key", sb.NewKey("wrong2"), "--in", container, "--out", sb.P("dest", "o4")).Code);
            Assert.Equal(3, sb.Run("decrypt", "--key", key, "--in", input, "--out", sb.P("dest", "o5")).Code);
            File.Delete(sb.P("wrong2"));

            Assert.Equal(before, CliSandbox.Snapshot(sb.Root));
            Assert.Equal(stamp, Directory.GetLastWriteTimeUtc(sb.P("dest")));
        }
    }
}
