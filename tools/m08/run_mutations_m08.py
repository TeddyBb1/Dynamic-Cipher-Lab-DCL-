#!/usr/bin/env python3
"""Targeted mutation tests of M08: container header and core, buffer clearing, and (new) the CLI with file publication, key files and inputs.

  python -I run_mutations_m08.py REPO WORK DOTNET [--results FILE] [--workers N] [--check] [--only ID,ID] [--unix]

REPO is never modified: src/, tests/ and docs/crypto/vectors are copied to WORK/treeN (WORK must not exist). Every edit must apply exactly once. A mutant is
DETECTED only if it builds, tests ran and at least one failed. The run stops at the first failing test (-stopOnFail), so the killer listed is one of possibly many.
Library mutants run the Encryption tests, CLI mutants the Cli tests. --unix selects the mutants of code that runs only on Linux/macOS.
Definitions with an M07 id are those of tools/research/run_mutations_m07.py translated to the renamed types, for the files that M08 changed, and all 29 M07 survivors.
"""
import importlib.util, os, queue, re, shutil, subprocess, sys, threading, time

os.environ["MUT_ALL"] = "1"  # the M07 file keeps only a subset otherwise

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("m07", os.path.join(HERE, "..", "research", "run_mutations_m07.py"))
m07 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m07)

E = "src/DCL.Cryptography/Encryption/"
C = "src/DCL.Cli/"
MUT = []  # (id, description, file, old, new, scope)


def L(i, d, f, o, n):
    MUT.append((i, d, [(E + f, o, n)], "lib"))


def K(i, d, f, o, n, scope="cli"):
    MUT.append((i, d, [(C + f, o, n)], scope))


SURV = set(m07.EQUIVALENT)
REWRITTEN = {"H03", "H04", "H14", "H15", "H16", "H17", "H22", "H38", "H40", "L05", "L06", "L07", "L08", "L09", "L10", "L11", "C73", "C74", "N09", "C38", "C23", "C24", "C25", "C26", "C27", "C59", "C60", "C61", "C62", "N10"}
AAD = {"(0, 5)": "(0, 6)", "(5, 1)": "(6, 1)", "(6, 1)": "(7, 1)", "(7, 1)": "(9, 1)", "(8, 2)": "(10, 2)", "(10, 32)": "(12, 32)", "(42, 12)": "(44, 12)", "(54, 32)": "(56, 32)", "(86, 4)": "(88, 8)"}


def moved(text):
    """The AAD-exclusion mutants name header offsets: M07 layout to version 1 layout."""
    return re.sub(r"c\.AsSpan(\(\d+, \d+\))\.Clear", lambda m: "c.AsSpan" + AAD[m[1]] + ".Clear", text)


rename = lambda s: s.replace("Envelope", "Container").replace("envelope", "container")
for mid, desc, _, edits in m07.MUTATIONS:
    if (mid[0] in "HCN" or mid in SURV) and mid not in REWRITTEN:
        MUT.append((mid, desc, [(rename(f).replace("\\", "/"), rename(o), moved(rename(n))) for f, o, n in edits], "lib"))

H, CO, IL = "ContainerHeader.cs", "ContainerCore.cs", "IInnerLayer.cs"
off = " && header.Length < 0"
# M07 definitions whose text changed
L("H03", "version check removed", H, "!= ContainerLimits.FormatVersion)", "!= ContainerLimits.FormatVersion" + off + ")")
L("H04", "version check widened (accepts 0 and 1)", H, "if (BinaryPrimitives.ReadUInt16BigEndian(header[VersionOffset..]) != ContainerLimits.FormatVersion)", "if (BinaryPrimitives.ReadUInt16BigEndian(header[VersionOffset..]) > ContainerLimits.FormatVersion)")
L("H14", "generatorVersion check removed", H, "if (generatorVersion != GeneratorVersionFor(mode))", "if (generatorVersion != GeneratorVersionFor(mode)" + off + ")")
L("H17", "generatorVersion: 0 or 4 accepted in either mode", H, "if (generatorVersion != GeneratorVersionFor(mode))", "if (generatorVersion != 0 && generatorVersion != 4)")
L("H22", "payload-length check removed", H, "if (payload > ContainerLimits.MaxPayloadLength || !IsValidPayloadLength(mode, (long)payload))", "if (payload > ContainerLimits.MaxPayloadLength)")
L("H38", "header of 95 bytes accepted", H, "if (header.Length < ContainerLimits.HeaderLength ||", "if (header.Length < ContainerLimits.HeaderLength - 1 ||")
L("H40", "payload length read little-endian", H, "ReadUInt64BigEndian(header[PayloadLengthOffset..])", "ReadUInt64LittleEndian(header[PayloadLengthOffset..])")
L("L05", "encrypt: IV not zeroed", IL, 'DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, cancellationToken);\n        }\n        finally\n        {\n            SecretMemory.Clear(iv, "IV", _secretObserver);', 'DclCbcEngine.Encrypt(pipeline, iv, plaintext, payload, cancellationToken);\n        }\n        finally\n        {\n            _secretObserver?.Invoke("IV", !iv.ContainsAnyExcept((byte)0));')
L("L06", "decrypt: IV not zeroed", IL, 'return length;\n        }\n        finally\n        {\n            SecretMemory.Clear(iv, "IV", _secretObserver);', 'return length;\n        }\n        finally\n        {\n            _secretObserver?.Invoke("IV", !iv.ContainsAnyExcept((byte)0));')
L("L07", "encrypt: pipeline not disposed", IL, "            DisposePipeline(pipeline);\n        }\n    }\n\n    public int Decrypt", "        }\n    }\n\n    public int Decrypt")
L("L08", "decrypt: pipeline not disposed", IL, "            DisposePipeline(pipeline);\n        }\n    }\n\n    private void DisposePipeline", "        }\n    }\n\n    private void DisposePipeline")
L("L09", "round keys not zeroed", IL, 'SecretMemory.Clear(roundKeys, "RoundKeys", _secretObserver);', '_secretObserver?.Invoke("RoundKeys", !roundKeys.ContainsAnyExcept((byte)0));')
L("L10", "K_T not zeroed in finally (early clear kept)", IL, '            SecretMemory.Clear(transformKey, "K_T", _secretObserver);\n', "")
L("L11", "early K_T clear removed", IL, '            SecretMemory.Clear(transformKey, "K_T.early", _secretObserver);\n', "")
L("C73", "encrypt: K_A not zeroed", CO, '            SecretMemory.Clear(keyA, "K_A", context.SecretObserver);\n            Release(context, "Encrypt.Release.payload"', '            Release(context, "Encrypt.Release.payload"')
L("C74", "authenticate: K_A not zeroed", CO, 'finally\n        {\n            SecretMemory.Clear(keyA, "K_A", context.SecretObserver);\n        }\n    }', "finally\n        {\n        }\n    }")
L("N09", "decrypt: payload released only after the result was allocated", CO, '                Release(context, "Decrypt.Release.payload", payload, payloadPooled);\n                payload = null;\n                context', "                context")
L("C38", "AAD re-serialized from the parsed fields instead of the bytes read", CO, "var aad = headerBytes; // the bytes", "Span<byte> aad = stackalloc byte[ContainerLimits.HeaderLength]; ContainerHeader.Write(aad, header.Mode, header.Algorithm, header.PayloadLength); headerBytes[12..88].CopyTo(aad[12..88]); // the bytes")
W = "ContainerHeader.Write(header, options.Mode, options.Algorithm, payloadLength);"
L("C27", "mode 1: seed region set to a non-zero value by the writer", CO, W, W + " if (options.Mode == DclMode.AeadOnly) { header[ContainerHeader.SeedOffset] = 1; }")
L("C59", "negative inner length not rejected explicitly", CO, "if (plaintextLength < 0 || plaintextLength > length", "if (plaintextLength > length")
L("C60", "inner length above the payload length not rejected", CO, "plaintextLength < 0 || plaintextLength > length ||", "plaintextLength < 0 ||")
# new in the library
i = next(m for m in MUT if m[0] == "C36")
MUT.append(("V13", "AAD (both sides) excludes the key schedule version", [(f, o, n.replace("(88, 8)", "(8, 1)")) for f, o, n in i[2]], "lib"))
L("V01", "version: only the low byte checked", H, "if (BinaryPrimitives.ReadUInt16BigEndian(header[VersionOffset..]) !=", "if (header[VersionOffset + 1] !=")
L("V02", "key schedule version check removed", H, "if (header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion)", "if (header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion" + off + ")")
L("V03", "key schedule version 0 accepted", H, "if (header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion)", "if (header[KeyScheduleVersionOffset] > ContainerLimits.KeyScheduleVersion)")
L("V04", "writer omits the key schedule version", H, "        header[KeyScheduleVersionOffset] = ContainerLimits.KeyScheduleVersion;\n", "")
L("V05", "length truncated to 32 bits before the checks", H, "ReadUInt64BigEndian(header[PayloadLengthOffset..]);", "ReadUInt64BigEndian(header[PayloadLengthOffset..]) & 0xFFFFFFFF;")
L("V06", "64-bit cap comparison removed (range check on the signed value remains)", H, "if (payload > ContainerLimits.MaxPayloadLength || !IsValid", "if (!IsValid")
L("V07", "key schedule check after the flags check", H, "if (header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion)", "if (header[FlagsOffset] == 0 && header[KeyScheduleVersionOffset] != ContainerLimits.KeyScheduleVersion)")
L("V08", "plaintext cap after the inner layer removed", CO, " || plaintextLength > ContainerLimits.MaxPlaintextLength)", ")")
L("V09", "SecretMemory.Clear does not clear", "SecretMemory.cs", "CryptographicOperations.ZeroMemory(secret);", "_ = secret;")
L("V10", "SecretMemory.Clear leaves the last byte", "SecretMemory.cs", "ZeroMemory(secret);", "ZeroMemory(secret[..^1]);")
L("V11", "default mode is the experimental one", "EncryptionOptions.cs", "DclMode mode = DclMode.AeadOnly", "DclMode mode = DclMode.DclInsideAead")
MUT.append(("V12", "pipeline disposal does not clear the round keys", [("src/DCL.Cryptography/Transformations/XorRoundKeyTransformation.cs", "CryptographicOperations.ZeroMemory(", "_ = nameof(CryptographicOperations.ZeroMemory) + (object)(")], "lib"))
# CLI
A, O, KF, IN, PG, FP, CG = "CliApp.cs", "OutputWriter.cs", "KeyFiles.cs", "InputFiles.cs", "PathGuard.cs", "FilePublisher.cs", "CancelGuard.cs"
K("X01", "publication replaces an existing file (Windows)", FP, "File.Move(temp, destination, overwrite: false)", "File.Move(temp, destination, overwrite: true)")
K("X02", "default --mode is dcl", A, 'GetOrDefault("--mode", "aead")', 'GetOrDefault("--mode", "dcl")')
K("X03", "--mode aead mapped to the experimental mode", A, '"aead" => DclMode.AeadOnly,', '"aead" => DclMode.DclInsideAead,')
K("X04", "chacha silently mapped to AES", A, '"chacha" => AeadAlgorithm.ChaCha20Poly1305,', '"chacha" => AeadAlgorithm.Aes256Gcm,')
K("X05", "encrypt: platform probe ignored", A, "if (!probe(algorithm))", "if (!probe(algorithm) && args0 < 0)".replace("args0", "algorithm"))
K("X06", "decrypt: platform probe ignored", A, "if (!probe(header.Algorithm))", "if (!probe(header.Algorithm) && header.PayloadLength < 0)")
K("X07", "encrypt: key array not zeroed", A, "            Zero(key);\n            Zero(plaintext);\n            Zero(container);", "            Zero(plaintext);\n            Zero(container);")
K("X08", "decrypt: plaintext array not zeroed", A, "            Zero(key);\n            Zero(plaintext);\n        }\n    }\n\n    private static int Verify", "            Zero(key);\n        }\n    }\n\n    private static int Verify")
K("X09", "failed authentication exits 0 in verify", A, "            return AuthFailed;\n        }\n        finally\n        {\n            Zero(key);\n        }\n    }\n\n    private static int Profile", "            return Ok;\n        }\n        finally\n        {\n            Zero(key);\n        }\n    }\n\n    private static int Profile")
K("X10", "inspect without a key claims AUTHENTICATED", A, "authentic == true\n", "authentic != false\n")
K("X11", "inspect with a key on a forged file claims AUTHENTICATED", A, "authentic == true\n", "authentic is not null\n")
K("X12", "inspect: failed authentication exits 0", A, "                    return AuthFailed;", "                    return Ok;")
K("X13", "inspect --key does not verify", A, "DclContainer.VerifyAuthentication(key!, container);", "true;")
K("X14", "experimental note removed", A, "if (mode == DclMode.DclInsideAead)", "if (mode == DclMode.DclInsideAead && container.Length < 0)")
K("X15", "encrypt does not register the cancel guard", A, "        byte[]? container = null;\n        using var guard = CancelGuard.Register();", "        byte[]? container = null;")
K("X16", "decrypt does not register the cancel guard", A, "        byte[]? plaintext = null;\n        using var guard = CancelGuard.Register();", "        byte[]? plaintext = null;")
K("X17", "option given twice accepted", A, "if (!o._values.TryAdd(name, args[i + 1]))", "if (!o._values.TryAdd(name, args[i + 1]) && args.Length < 0)")
K("X18", "flag given twice accepted", A, "if (!o._values.TryAdd(name, string.Empty))", "if (!o._values.TryAdd(name, string.Empty) && args.Length < 0)")
K("X19", "input limit one byte too large", A, "ContainerLimits.MaxPlaintextLength, Usage", "ContainerLimits.MaxPlaintextLength + 1, Usage")
K("W01", "existing output not checked up front", O, "if (File.Exists(full) || Directory.Exists(full))", "if (Directory.Exists(full))")
K("W02", "cancellation ignored between chunks", O, "                    ThrowIfCancelled(state);\n                    var chunk", "                    var chunk")
K("W03", "cancellation ignored before publication", O, "                    ThrowIfCancelled(state);\n                    SetHidden(temp, hidden: false);", "                    SetHidden(temp, hidden: false);")
K("W04", "temporary file not removed on failure", O, "                        File.Delete(path);", "                        _ = path;")
K("W05", "temporary file not zero-filled before removal", O, "                ZeroFill(stream, length);", "                _ = length;")
K("W06", "data not flushed to disk before publication", O, "                stream.Flush(true);\n                hooks", "                hooks")
K("W07", "writes are possible after a cancellation closed the writer", O, "                    if (_closed)", "                    if (_closed && data.Length < 0)".replace("data.Length", "temp.Length"))
K("W08", "output cleared of its content: only the first chunk is written", O, "done < data.Length; done += ChunkSize", "done < Math.Min(data.Length, ChunkSize); done += ChunkSize")
K("F01", "keygen ignores missing owner-only permissions", KF, "if (!restricted && !allowUnprotected)", "if (!restricted && !allowUnprotected && full.Length < 0)")
K("F02", "keygen: --allow-unprotected always on", A, 'KeyFiles.Create(o.Get("--out"), o.Has("--allow-unprotected"))', 'KeyFiles.Create(o.Get("--out"), true)')
K("F03", "keygen writes the key before the permission check", KF, "            var restricted = CheckOwnerOnly(stream);\n", "            RandomNumberGenerator.Fill(key); stream.Write(key);\n            var restricted = CheckOwnerOnly(stream);\n            stream.Position = 0;\n")
K("F04", "key is all zero", KF, "            RandomNumberGenerator.Fill(key);\n", "")
K("F05", "keygen overwrites an existing file (Windows)", KF, "Create(FileMode.CreateNew, FileSystemRights.Write", "Create(FileMode.Create, FileSystemRights.Write")
K("F06", "Windows: ACL protection not required", KF, "security.AreAccessRulesProtected && ", "")
K("F07", "Windows: other accounts tolerated", KF, " && allowed.TrueForAll(r => r.IdentityReference.Equals(user))", " && allowed.Exists(r => r.IdentityReference.Equals(user))")
K("F08", "Windows: ACL inherited from the directory", KF, "isProtected: true, preserveInheritance: false", "isProtected: false, preserveInheritance: true")
K("F09", "Unix: other-read bit ignored", KF, "UnixFileMode.UserWrite | UnixFileMode.UserExecute)) == 0", "UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.OtherRead)) == 0")
K("F10", "failed permission check counts as protected", KF, "            return false;\n        }\n    }\n\n", "            return true;\n        }\n    }\n\n")
K("F11", "keygen: file not removed after a refusal", KF, "                OutputWriter.Discard(stream, full, written, null);", "                stream.Dispose();")
K("F12", "keygen: key buffer not zeroed", KF, "        finally\n        {\n            CryptographicOperations.ZeroMemory(key);\n        }", "        finally\n        {\n        }")
K("I01", "key longer than 32 bytes accepted", IN, "if (stream.Length != key.Length)", "if (stream.Length < key.Length)")
K("I02", "input size limit not enforced", IN, "if (length > maxLength)", "if (length > maxLength && length < 0)")
K("I03", "file opened for shared writing", IN, "FileAccess.Read, FileShare.Read,", "FileAccess.Read, FileShare.ReadWrite,")
K("G01", "Windows device names accepted as output", PG, "if (IsReservedDeviceName(component))", "if (IsReservedDeviceName(component) && component.Length < 0)")
K("G02", "alternate data streams accepted as output", PG, "if (component.Contains(':'))", "if (component.Contains(':') && component.Length < 0)")
K("G03", "device namespace accepted", PG, "if (normalized.StartsWith(@\"\\\\.\\\"", "if (normalized.Length < 0 && normalized.StartsWith(@\"\\\\.\\\"")
K("S01", "signals: handler does not wait for the cleanup", CG, "        OutputWriter.AbortPending(); // the write", "        // the write")
# review fixes
K("R01", "out of memory escapes", A, "catch (OutOfMemoryException)\n", "catch (OutOfMemoryException) when (args.Length < 0)\n")
K("R02", "a failing console fails the command", A, "        try\n        {\n            writer.WriteLine(line);\n        }\n        catch (Exception ex) when (ex is IOException", "        try\n        {\n            writer.WriteLine(line);\n        }\n        catch (Exception ex) when (line.Length < 0 && ex is IOException")
K("R03", "keygen: cancellation ignored at commit", O, "            {\n                ThrowIfCancelled(_state);", "            {")
K("R04", "keygen: not registered for cancellation", A, "        using var guard = CancelGuard.Register();\n        if (!KeyFiles", "        if (!KeyFiles")
K("R05", "finished output not recorded as published", O, "                _published = true;\n                _pending = null;\n            }\n        }", "                _pending = null;\n            }\n        }")
K("R06", "header not judged before the size", A, "        _ = DclContainer.ReadHeader(head, length);\n", "")
# M09, D-11: decrypted data owner-only from the first byte
K("D01", "permissions of the decrypted temp file not verified", O, "if (ownerOnly && !KeyFiles.CheckOwnerOnly(stream))", "if (ownerOnly && stream is null)")
K("D02", "decrypted temp file created with inherited permissions", O, "? KeyFiles.OpenRestricted(temp, FileShare.Delete)", "? new FileStream(temp, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.Delete, BufferSize = 1 })")
K("D03", "unprotected file system written without --allow-unprotected", O, "                    if (!allowUnprotected)\n", "                    if (allowUnprotected && !allowUnprotected)\n")
K("D04", "decrypt does not ask for an owner-only output", A, "ownerOnly: true, o.Has(", "ownerOnly: false, o.Has(")
K("D05", "no warning for an unprotected decrypted file", A, "            if (unprotected)\n", "            if (unprotected && output.Length < 0)\n")
K("D06", "decrypt: --allow-unprotected always on", A, 'ownerOnly: true, o.Has("--allow-unprotected")', "ownerOnly: true, true")
# code that runs only on Unix
K("U11", "output zero-filled after a link attempt", O, "linkAttempted ? 0 : written", "written", "unix")
K("U01", "Linux: rename may replace", FP, "destination, RenameNoReplace);", "destination, 0);", "unix")
K("U02", "Linux: error of renameat2 ignored", FP, "            throw Failure(error);\n        }\n\n        linkAttempted", "            return true;\n        }\n\n        linkAttempted", "unix")
K("U03", "link failure ignored", FP, "if (Link(temp, destination) != 0 ||", "if ((Link(temp, destination) != 0 && temp.Length == 0) ||", "unix")
K("U04", "link path leaves the temporary name", FP, "        return Unlink(temp) == 0;", "        return true;", "unix")
K("U05", "owner-only files created with the default mode", KF, "BufferSize = 1, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });", "BufferSize = 1 });", "unix")
K("U07", "keygen creates the key with the default mode", KF, "BufferSize = 1, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite }", "BufferSize = 1 }", "unix")
K("U08", "input longer than reported accepted", IN, "if (stream.ReadByte() >= 0)", "if (stream.ReadByte() >= 0 && stream.Length < 0)", "unix")
K("U09", "device names rejected in Unix directories", PG, "(i < components.Length - 1 && !OperatingSystem.IsWindows())", "(i < components.Length - 1 && OperatingSystem.IsWindows())", "unix")
K("U10", "a dangling symbolic link output is replaced (plain move)", FP, "if (OperatingSystem.IsWindows())\n        {\n            File.Move(temp, destination, overwrite: false);", "if (!OperatingSystem.IsMacOS())\n        {\n            File.Move(temp, destination, overwrite: true);", "unix")

# Survivors with a written reason. "same behaviour": no input distinguishes the mutant. The other kinds are residual limits, not equivalence.
RESIDUAL = {
    "V06": ("same behaviour", "any 64-bit value above the cap is either above the cap or negative as a signed number, and the range check that follows rejects both"),
    "C59": ("same behaviour", "allocating an array of negative length throws inside the same try, which gives the same constant failure"),
    "F08": ("same behaviour here", "a file created with an explicit ACL is reported as protected by Windows either way (measured on NTFS)"),
    "I03": ("not tested", "sharing affects only a concurrent writer; RequireEnd and the single read bound the effect"),
    "W06": ("not observable", "only a power failure shows a missing flush"),
    "S01": ("process level", "the handler ends the process; checked with real processes in acceptance.py, not by the in-process tests"),
    "F10": ("not provoked", "needs a file system that refuses the permission query"),
    "F12": ("not observable", "the pinned array is local to keygen; code review only"),
    "X07": ("not observable", "the array is local to the command; code review only"),
    "X08": ("not observable", "the array is local to the command; code review only"),
    "A02": ("platform dependent", "both algorithms exist on the tested platforms"), "A03": ("platform dependent", "as A02"),
    "A04": ("platform dependent", "as A02"), "A05": ("platform dependent", "as A02"),
    "E23": ("timing not verified", "same verdict; the data-independent structure is a code-review property and runs only after authentication"),
    "E24": ("timing not verified", "as E23"),
    "C56": ("redundant here", "the .NET classes already cleared the buffer in every observed failure; undocumented, so the explicit clear stays"),
    "A09": ("redundant here", "as C56"),
    "H44": ("same behaviour", "the parser accepts only generator version 4 in mode 2 and the policy cannot exclude it"),
}
for i in ("E30", "E45", "H30", "C27", "C31", "C38", "C57", "C79", "N06", "N23"):
    RESIDUAL[i] = ("same behaviour", "M07 argument, still valid: " + m07.EQUIVALENT[i][:110])


def run(cmd, cwd, env, timeout):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def test(tree, dotnet, env, scope, stop=True):
    d = os.path.join(tree, "tests", "DCL.Cryptography.Tests")
    b = run([dotnet, "build", "-c", "Release", "-nologo", "-p:TreatWarningsAsErrors=false", "-p:RunAnalyzers=false", "-nodeReuse:false", "-p:UseSharedCompilation=false"], d, env, 300)
    if b.returncode != 0:
        return "BUILD-ERROR", "; ".join(sorted(set(re.findall(r"error \w+: [^\r\n\[]*", b.stdout)))[:2])
    exe = os.path.join(d, "bin", "Release", "net10.0", "DCL.Cryptography.Tests" + (".exe" if os.name == "nt" else ""))
    t = run([exe, "-noColor", "-namespace", "DCL.Cryptography.Tests." + ("Encryption" if scope == "lib" else "Cli")] + (["-stopOnFail"] if stop else []), d, env, 400)
    m = re.search(r"Total: (\d+), Errors: (\d+), Failed: (\d+)", t.stdout)
    if not m or int(m[1]) == 0:
        return "INVALID-RUN", t.stdout[-300:]
    if int(m[2]) + int(m[3]) > 0:
        names = re.findall(r"^\s+DCL\.Cryptography\.Tests\.\w+\.(\S+?)(?:\(.*)? \[FAIL\]", t.stdout, re.M)
        return "DETECTED", "; ".join(list(dict.fromkeys(names))[:3])
    return "SURVIVED", m[1] + " tests"


def main():
    a = sys.argv[1:]
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d
    repo, work, dotnet = a[:3]
    only = opt("--only", None)
    chosen = [m for m in MUT if (only is None or m[0] in only.split(",")) and (only is not None or (m[3] == "unix") == ("--unix" in a))]
    bad = []
    for mid, _, edits, _ in chosen:
        for f, o, _ in edits:
            text = m07.read(os.path.join(repo, f)) if os.path.exists(os.path.join(repo, f)) else ""
            if text.count(m07.norm(text, o)) != 1:
                bad.append(mid)
                print("NOT APPLICABLE", mid, f, text.count(m07.norm(text, o)))
    print(len(chosen), "mutants,", len(bad), "not applicable; duplicates:", len(chosen) - len({m[0] for m in chosen}))
    if "--check" in a or bad:
        return 1 if bad else 0
    env = dict(os.environ, DOTNET_ROOT=os.path.dirname(dotnet), DOTNET_CLI_TELEMETRY_OPTOUT="1")
    os.makedirs(work)
    trees = []
    for i in range(int(opt("--workers", "4"))):
        t = os.path.join(work, f"tree{i}")
        for s in ("src", "tests", "docs/crypto/vectors"):
            shutil.copytree(os.path.join(repo, s), os.path.join(t, s), ignore=lambda d, n: [x for x in n if x in ("bin", "obj", "TestResults")])
        trees.append(t)
    for scope in ("lib", "cli"):
        r = test(trees[0], dotnet, env, scope, stop=False)
        print("BASELINE", scope, *r, flush=True)
        if r[0] != "SURVIVED":
            return 2
    q, out, lock = queue.Queue(), {}, threading.Lock()
    for m in chosen:
        q.put(m)

    def worker(tree):
        while True:
            try:
                mid, desc, edits, scope = q.get_nowait()
            except queue.Empty:
                return
            t0 = time.time()
            originals = m07.apply_edits(tree, [(os.path.normpath(f), o, n) for f, o, n in edits])
            try:
                st, info = test(tree, dotnet, env, scope) if originals is not None else ("NOT-APPLIED", "")
            except subprocess.TimeoutExpired:
                st, info = "TIMEOUT", "not counted as detected"
            finally:
                for p, o in (originals or {}).items():
                    m07.write(p, o)
            if st == "SURVIVED":
                info = " / ".join(RESIDUAL[mid]) if mid in RESIDUAL else "TEST GAP"
            with lock:
                out[mid] = f"{mid} | {desc} | {st} | {info} | {time.time() - t0:.0f}s"
                print(out[mid], flush=True)

    threads = [threading.Thread(target=worker, args=(t,)) for t in trees]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = [out[m[0]] for m in chosen]
    n = lambda s: sum(f"| {s} |" in x for x in lines)
    lines.append(f"TOTAL {len(lines)}, DETECTED {n('DETECTED')}, SURVIVED {n('SURVIVED')} (test gaps {sum('TEST GAP' in x for x in lines)}), OTHER {len(lines) - n('DETECTED') - n('SURVIVED')}")
    print(lines[-1])
    if "--results" in a:
        m07.write(opt("--results", ""), "\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
