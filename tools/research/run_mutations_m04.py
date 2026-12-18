#!/usr/bin/env python3
"""Focused mutation tests for the M04 components (GF(2) matrices, AES table, affine S-box, analyser, generator V2) (standard library only).

Usage:  python run_mutations_m04.py <repo-root> <temporary-work-dir> <dotnet-executable> [results-file]

For every mutation the script copies nothing twice: it makes ONE isolated copy of the repository (without bin, obj, .git), applies a single textual
mutation, runs `dotnet test -c Release` in the copy and restores the file. The original tree is never modified.
A mutation counts as DETECTED only if (1) the mutated code builds, (2) the test run really executed (a 'total:' line was printed) and
(3) at least one test failed. Anything else is reported as BUILD-ERROR, INVALID-RUN or SURVIVED.
"""
import os, re, shutil, subprocess, sys, time

G = r"src\DCL.Cryptography\Generation"
M = r"src\DCL.Cryptography\Mathematics"
A = r"src\DCL.Cryptography\Analysis"
V2 = G + r"\CipherProfileGeneratorV2.cs"
BUILD = G + r"\AffineSBoxBuilder.cs"
HMAC = G + r"\HmacSha256ByteStream.cs"
PARTS = G + r"\ProfileParts.cs"
BM = M + r"\BinaryMatrix8.cs"
AN = A + r"\SBoxAnalyzer.cs"
MUTATIONS = [
    ("M01 incorrect matrix rank (last column never used)", BM, "for (var bit = 0; bit < Size && rank < Size; bit++)", "for (var bit = 0; bit < Size - 1 && rank < Size; bit++)"),
    ("M02 singular matrices accepted (rank >= 7 counts as invertible)", BM, "internal bool IsInvertible => Rank == Size;", "internal bool IsInvertible => Rank >= Size - 1;"),
    ("M03 identity matrix rejected by the generator", V2, "if (candidate.IsInvertible)", "if (candidate.IsInvertible && !candidate.Equals(BinaryMatrix8.Identity))"),
    ("M04 matrix bit order reversed", BM, ") & 1) << i;", ") & 1) << (7 - i);"),
    ("M05 matrices A and B swapped in the construction", BUILD, "destination[x] = (byte)(b.Apply(aes[a.Apply((byte)x) ^ u]) ^ v);", "destination[x] = (byte)(a.Apply(aes[b.Apply((byte)x) ^ u]) ^ v);"),
    ("M06 input translation placed outside matrix A", BUILD, "aes[a.Apply((byte)x) ^ u]", "aes[a.Apply((byte)(x ^ u))]"),
    ("M07 one AES table entry wrong", M + r"\AesSBox.cs", "0x63,0x7C,0x77,0x7B,", "0x63,0x7C,0x77,0x7A,"),
    ("M08 Walsh butterfly wrong", AN, "values[j + h] = x - y;", "values[j + h] = x + y;"),
    ("M09 trivial Walsh mask b = 0 included", AN, "var max = 0;\n        for (var b = 1; b < Size; b++)", "var max = 0;\n        for (var b = 0; b < Size; b++)"),
    ("M10 differential maximum includes input difference 0", AN, "var delta = 0;\n        for (var a = 1; a < Size; a++)", "var delta = 0;\n        for (var a = 0; a < Size; a++)"),
    ("M11 wrong nonlinearity formula", AN, "(Size / 2) - (MaxAbsWalsh(table) / 2)", "(Size / 2) - (MaxAbsWalsh(table) / 4)"),
    ("M12 incorrect generator version label", V2, "public const ushort Version = 2;", "public const ushort Version = 1;"),
    ("M13 wrong V2 stream label", HMAC, '"DCL-128/v2/profile"u8', '"DCL-128/v2/profilf"u8'),
    ("M14 u and v read in swapped order", V2, "var u = source.Next();\n            var v = source.Next();", "var v = source.Next();\n            var u = source.Next();"),
    ("M15 matrix B drawn before matrix A", V2, "aRej += DrawInvertibleMatrix(source, out var a);\n            bRej += DrawInvertibleMatrix(source, out var b);", "bRej += DrawInvertibleMatrix(source, out var b);\n            aRej += DrawInvertibleMatrix(source, out var a);"),
    ("M16 permutation drawn before the affine parameters", V2, "            aRej += DrawInvertibleMatrix(source, out var a);\n            bRej += DrawInvertibleMatrix(source, out var b);\n            var u = source.Next();\n            var v = source.Next();\n            AffineSBoxBuilder.Build(a, u, b, v, table);\n\n            permRej += ProfileParts.DrawPermutation(source, permutation, 16, \"p\");\n", "            permRej += ProfileParts.DrawPermutation(source, permutation, 16, \"p\");\n            aRej += DrawInvertibleMatrix(source, out var a);\n            bRej += DrawInvertibleMatrix(source, out var b);\n            var u = source.Next();\n            var v = source.Next();\n            AffineSBoxBuilder.Build(a, u, b, v, table);\n\n"),
    ("M17 candidate cap off by one for binary matrices (129)", V2, "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;", "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts + 1;"),
    ("M18 shared candidate cap off by one (127)", PARTS, "internal const int MaxCandidateAttempts = 128;", "internal const int MaxCandidateAttempts = 127;"),
    ("M19 fresh-seed retry cap 5", V2, "public const int MaxFreshSeedAttempts = 4;", "public const int MaxFreshSeedAttempts = 5;"),
    ("M20 provenance check always true (V2)", V2, "return Generate(profile.Seed.AsSpan()).Equals(profile);", "return true;"),
    ("M21 version 2 not in the supported list", r"src\DCL.Cryptography\Domain\ProfileLimits.cs", "SupportedGeneratorVersions => [0, 1, 2];", "SupportedGeneratorVersions => [0, 1];"),
    ("M22 cycle lengths not sorted", AN, "        lengths.Sort();\n", ""),
    ("M23 Moebius transform direction wrong", AN, "anf[j + h] ^= anf[j];", "anf[j] ^= anf[j + h];"),
    ("M24 fixed point count wrong", AN, "if (table[x] == x)", "if (table[x] == 0)"),
    ("M25 V1 stream label broken (V1 regression)", HMAC, '"DCL-128/v1/profile"u8', '"DCL-128/v1/profilf"u8'),
    ("M26 shared round layout: SubstituteBytes before XorRoundKey (V1 and V2)", PARTS, "descriptors[0] = new TransformationDescriptor(TransformationType.XorRoundKey, []);\n        descriptors[1] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);", "descriptors[1] = new TransformationDescriptor(TransformationType.XorRoundKey, []);\n        descriptors[0] = new TransformationDescriptor(TransformationType.SubstituteBytes, table);"),
    ("M27 shared transformation order never shuffled (V1 and V2)", PARTS, "        BoundedSampler.Shuffle(source, order);\n", ""),
    ("M28 Walsh spectrum indexed transposed", AN, "spectrum[(a * Size) + b] = f[a];", "spectrum[(b * Size) + a] = f[a];"),
    ("M29 DDT difference direction wrong", AN, "ddt[(a * Size) + (table[x ^ a] ^ table[x])]++;", "ddt[(a * Size) + (table[x ^ a] ^ x)]++;"),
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
        try:
            proc = subprocess.run([dotnet, "test", "-c", "Release"], cwd=tests, env=env, capture_output=True, text=True, timeout=900)
        except subprocess.TimeoutExpired:
            lines.append(f"{name}: TIMEOUT (not counted as detected)")
            print(lines[-1], flush=True)
            open(path, "w", encoding="utf-8", newline="").write(original)
            continue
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
