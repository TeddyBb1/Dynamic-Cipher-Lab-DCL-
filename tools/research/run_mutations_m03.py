#!/usr/bin/env python3
"""Focused mutation tests for the M03 generator (standard library only).

Usage:  python run_mutations_m03.py <repo-root> <temporary-work-dir> <dotnet-executable> [results-file]

For every mutation the script copies nothing twice: it makes ONE isolated copy of the repository (without bin, obj, .git), applies a single textual
mutation, runs `dotnet test -c Release` in the copy and restores the file. The original tree is never modified.
A mutation counts as DETECTED only if (1) the mutated code builds, (2) the test run really executed (a 'total:' line was printed) and
(3) at least one test failed. Anything else is reported as BUILD-ERROR, INVALID-RUN or SURVIVED.
"""
import os, re, shutil, subprocess, sys, time

G = r"src\DCL.Cryptography\Generation"
MUTATIONS = [
    ("G01 counter encoded little-endian", G + r"\HmacSha256ByteStream.cs", "BinaryPrimitives.WriteUInt32BigEndian(data.Slice(18, 4), counter);", "BinaryPrimitives.WriteUInt32LittleEndian(data.Slice(18, 4), counter);"),
    ("G02 domain label changed", G + r"\HmacSha256ByteStream.cs", '"DCL-128/v1/profile"u8', '"DCL-128/v1/profilf"u8'),
    ("G03 trailing 0x01 byte changed", G + r"\HmacSha256ByteStream.cs", "data[22] = 0x01;", "data[22] = 0x02;"),
    ("G04 rejection sampling removed", G + r"\BoundedSampler.cs", "if (x < limit)", "if (x < limit || x >= 0)"),
    ("G05 limit computed with 255 (n = 256 broken)", G + r"\BoundedSampler.cs", "var limit = (256 / n) * n;", "var limit = (255 / n) * n;"),
    ("G06 biased shuffle bound Sample(i) instead of Sample(i + 1)", G + r"\BoundedSampler.cs", "var j = Sample(source, i + 1);", "var j = Sample(source, i);"),
    ("G07 shuffle iterates only down to 2", G + r"\BoundedSampler.cs", "for (var i = items.Length - 1; i >= 1; i--)", "for (var i = items.Length - 1; i >= 2; i--)"),
    ("G08 generation order: matrix drawn before rotation", G + r"\CipherProfileGenerator.cs", "            rotRej += DrawRotation(source, rotation);\n            matRej += DrawMatrix(source, matrix);", "            matRej += DrawMatrix(source, matrix);\n            rotRej += DrawRotation(source, rotation);"),
    ("G09 generation order: permutation drawn before substitution", G + r"\CipherProfileGenerator.cs", '            subRej += DrawPermutation(source, table, 256, "s");\n            permRej += DrawPermutation(source, permutation, 16, "p");', '            permRej += DrawPermutation(source, permutation, 16, "p");\n            subRej += DrawPermutation(source, table, 256, "s");'),
    ("G10 singular and identity matrices accepted", G + r"\CipherProfileGenerator.cs", 'if (ProfileValidator.CheckMatrix(destination, "m") is null)', 'if (ProfileValidator.CheckMatrix(destination, "m") is null || destination.Length == 16)'),
    ("G11 identity permutation accepted", G + r"\CipherProfileGenerator.cs", 'if (ProfileValidator.CheckPermutation(destination[..size], size, kind) is null)', 'if (ProfileValidator.CheckPermutation(destination[..size], size, kind) is null || size > 0)'),
    ("G12 all-zero rotation accepted", G + r"\CipherProfileGenerator.cs", 'if (ProfileValidator.CheckRotations(destination, "r") is null)', 'if (ProfileValidator.CheckRotations(destination, "r") is null || destination.Length == 4)'),
    ("G13 round order: SubstituteBytes before XorRoundKey", G + r"\CipherProfileGenerator.cs", "descriptors[0] = new TransformationDescriptor(TransformationType.XorRoundKey, []);\n            descriptors[1] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);", "descriptors[1] = new TransformationDescriptor(TransformationType.XorRoundKey, []);\n            descriptors[0] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);"),
    ("G14 transformation order never shuffled", G + r"\CipherProfileGenerator.cs", "            BoundedSampler.Shuffle(source, order);\n", ""),
    ("G15 candidate cap off by one (129)", G + r"\CipherProfileGenerator.cs", "public const int MaxCandidateAttempts = 128;", "public const int MaxCandidateAttempts = 129;"),
    ("G16 stream block budget off by one (65,535)", G + r"\HmacSha256ByteStream.cs", "internal const int MaxBlocks = 65_536;", "internal const int MaxBlocks = 65_535;"),
    ("G17 sampling attempts cap 1,023", G + r"\BoundedSampler.cs", "internal const int MaxSampleAttempts = 1_024;", "internal const int MaxSampleAttempts = 1_023;"),
    ("G18 provenance check always true", G + r"\CipherProfileGenerator.cs", "return Generate(profile.Seed.AsSpan()).Equals(profile);", "return true;"),
    ("G20 any zero rotation rejected instead of all four zero", G + r"\CipherProfileGenerator.cs", 'if (ProfileValidator.CheckRotations(destination, "r") is null)', 'if (ProfileValidator.CheckRotations(destination, "r") is null && !destination.Contains((byte)0))'),
    ("G19 generator version label changed to 2 in the profile", G + r"\CipherProfileGenerator.cs", "public const ushort Version = 1;", "public const ushort Version = 2;"),
]


def main():
    repo, work, dotnet = sys.argv[1], sys.argv[2], sys.argv[3]
    results_file = sys.argv[4] if len(sys.argv) > 4 else None
    if os.path.exists(work):
        shutil.rmtree(work)
    shutil.copytree(repo, work, ignore=lambda d, names: [n for n in names if n in ("bin", "obj", ".git", ".claude")])
    env = dict(os.environ)
    env["DOTNET_ROOT"] = os.path.dirname(dotnet)
    env["PATH"] = os.path.dirname(dotnet) + os.pathsep + env["PATH"]
    tests = os.path.join(work, "tests", "DCL.Cryptography.Tests")
    lines, detected = [], 0
    for name, rel, old, new in MUTATIONS:
        path = os.path.join(work, rel)
        original = open(path, encoding="utf-8", newline="").read()
        old_text = old.replace("\n", "\r\n") if "\r\n" in original else old
        new_text = new.replace("\n", "\r\n") if "\r\n" in original else new
        if original.count(old_text) != 1:
            lines.append(f"{name}: NOT-APPLIED")
            print(lines[-1], flush=True)
            continue
        open(path, "w", encoding="utf-8", newline="").write(original.replace(old_text, new_text, 1))
        started = time.time()
        proc = subprocess.run([dotnet, "test", "-c", "Release"], cwd=tests, env=env, capture_output=True, text=True)
        out = proc.stdout + proc.stderr
        total = re.search(r"total: (\d+)", out)
        failed = re.search(r"failed: (\d+)", out)
        if re.search(r"error (CS|xUnit|CA|IDE)\d+", out):
            status = "BUILD-ERROR"
        elif not total:
            status = "INVALID-RUN"
        elif proc.returncode != 0 and failed and int(failed.group(1)) > 0:
            status = "DETECTED"
            detected += 1
        else:
            status = "SURVIVED"
        lines.append(f"{name}: {status} (tests={total.group(1) if total else '?'}, failed={failed.group(1) if failed else '?'}, {time.time() - started:.0f}s)")
        print(lines[-1], flush=True)
        open(path, "w", encoding="utf-8", newline="").write(original)
    summary = f"DETECTED {detected} of {len(MUTATIONS)}"
    print(summary)
    if results_file:
        open(results_file, "w", encoding="utf-8").write("\n".join(lines + [summary]) + "\n")


if __name__ == "__main__":
    main()
