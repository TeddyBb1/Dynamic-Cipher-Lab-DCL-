#!/usr/bin/env python3
"""Focused mutation tests for the M05 components (GF(256) matrix algebra, exact diffusion analysis, Cauchy construction, generator V3, 128-bit layer analysis, V1/V2 regression) (standard library only).

Usage:  python run_mutations_m05.py <repo-root> <temporary-work-dir> <dotnet-executable> [results-file]   (add --check as the 5th argument to only verify that every mutation applies exactly once)

For every mutation the script copies nothing twice: it makes ONE isolated copy of the repository (without bin, obj, .git), applies a single textual
mutation, runs `dotnet test -c Release` in the copy and restores the file. The original tree is never modified.
A mutation counts as DETECTED only if (1) the mutated code builds, (2) the test run really executed (a 'total:' line was printed) and
(3) at least one test failed. Anything else is reported as BUILD-ERROR, INVALID-RUN or SURVIVED.
"""
import os, re, shutil, subprocess, sys, time

G = r"src\DCL.Cryptography\Generation"
M = r"src\DCL.Cryptography\Mathematics"
A = r"src\DCL.Cryptography\Analysis"
V3 = G + r"\CipherProfileGeneratorV3.cs"
V2 = G + r"\CipherProfileGeneratorV2.cs"
CAUCHY = G + r"\CauchyMatrix.cs"
HMAC = G + r"\HmacSha256ByteStream.cs"
PARTS = G + r"\ProfileParts.cs"
GF = M + r"\Gf256.cs"
GM = A + r"\Gf256Matrix.cs"
DA = A + r"\DiffusionAnalyzer.cs"
BL = A + r"\BinaryLinearMap128.cs"
LIM = r"src\DCL.Cryptography\Domain\ProfileLimits.cs"
MUTATIONS = [
    ("N01 incorrect GF(256) polynomial (0x11D)", GF, "internal const int Polynomial = 0x11B;", "internal const int Polynomial = 0x11D;"),
    ("N02 incorrect rank: last column never used", GM, "for (var col = 0; col < cols && rank < rows; col++)", "for (var col = 0; col < cols - 1 && rank < rows; col++)"),
    ("N03 Laplace expansion overwrites instead of accumulating", GM, "det ^= Gf256.Multiply(entry, Laplace(minor, n - 1));", "det = Gf256.Multiply(entry, Laplace(minor, n - 1));"),
    ("N04 kernel vector pivot coefficient dropped", GM, "v[pivotColumns[r]] = a[(r * cols) + free];", "v[pivotColumns[r]] = 0;"),
    ("N05 skipped square submatrices of size 3 in the MDS test", DA, "checkedCount++;\n            var sub", "checkedCount++;\n            if (rows.Length == 3) { continue; }\n            var sub"),
    ("N06 skipped square submatrices of size 2 in the MDS test", DA, "checkedCount++;\n            var sub", "checkedCount++;\n            if (rows.Length == 2) { continue; }\n            var sub"),
    ("N07 submatrix enumeration omits the full 4x4 row set", DA, "for (var rm = 1; rm < 16; rm++)\n        {\n            for (var cm = 1; cm < 16; cm++)", "for (var rm = 1; rm < 15; rm++)\n        {\n            for (var cm = 1; cm < 16; cm++)"),
    ("N08 support-rank uses rows J instead of the complement J^c", DA, "var complement = Indices(~jm & 15);", "var complement = Indices(jm);"),
    ("N09 branch number never improved (first pair wins)", DA, "if (best is not null && total >= best.Value)", "if (best is not null)"),
    ("N10 linear branch number without transpose", DA, "return DifferentialBranchNumber(Gf256Matrix.Transpose(matrix, 4, 4));", "return DifferentialBranchNumber(matrix);"),
    ("N11 witness taken from the wrong input support", DA, "x[inputIndices[k]] = kernel[k];", "x[inputIndices[(k + 1) % inputIndices.Length]] = kernel[k];"),
    ("N12 EQUIVALENT-MUTANT branch number off by one in the pair total for the full input support", DA, "var total = int.PopCount(im) + int.PopCount(jm);", "var total = int.PopCount(im) + int.PopCount(jm) + (im == 15 ? 1 : 0);"),
    ("N12b branch number off by one for single-column input supports", DA, "var total = int.PopCount(im) + int.PopCount(jm);", "var total = int.PopCount(im) + int.PopCount(jm) + (int.PopCount(im) == 1 ? 1 : 0);"),
    ("N13 duplicate selected parameters (assignment instead of swap)", CAUCHY, "(pool[i], pool[j]) = (pool[j], pool[i]);", "pool[i] = pool[j];"),
    ("N14 partial shuffle off by one (only seven draws)", CAUCHY, "for (var i = 0; i < ParameterCount; i++)\n        {\n            var j", "for (var i = 0; i < ParameterCount - 1; i++)\n        {\n            var j"),
    ("N15 partial shuffle range off by one (Sample(255 - i))", CAUCHY, "BoundedSampler.Sample(source, 256 - i)", "BoundedSampler.Sample(source, 255 - i)"),
    ("N16 zero excluded from the pool (values shifted by one)", CAUCHY, "pool[i] = (byte)i;", "pool[i] = (byte)((i + 1) & 0xFF);"),
    ("N17 wrong Cauchy denominator", CAUCHY, "Gf256.Inverse((byte)(parameters[i] ^ parameters[4 + j]))", "Gf256.Inverse((byte)(parameters[i] ^ parameters[4 + j] ^ 1))"),
    ("N18 missing multiplicative inverse", CAUCHY, "Gf256.Inverse((byte)(parameters[i] ^ parameters[4 + j]))", "(byte)(parameters[i] ^ parameters[4 + j])"),
    ("N19 transposed matrix storage", CAUCHY, "matrix[(4 * i) + j] = Gf256.Inverse", "matrix[(4 * j) + i] = Gf256.Inverse"),
    ("N20 y parameters taken from the first four elements", CAUCHY, "parameters[4 + j]))", "parameters[j]))"),
    ("N21 duplicate parameters accepted by Build", CAUCHY, "if (parameters[a] == parameters[b])", "if (parameters[a] == parameters[b] && a < 0)"),
    ("N22 wrong V3 stream label", HMAC, '"DCL-128/v3/profile"u8', '"DCL-128/v3/profilf"u8'),
    ("N23 wrong generator version label (V3 emits 2)", V3, "public const ushort Version = 3;", "public const ushort Version = 2;"),
    ("N24 wrong byte consumption order: Cauchy before the rotation draw", V3, "            permRej += ProfileParts.DrawPermutation(source, permutation, 16, \"p\");\n            rotRej += ProfileParts.DrawRotation(source, rotation);\n            CauchyMatrix.Draw(source, matrix); // step D (version 3): exactly eight bounded draws, no rejection\n", "            permRej += ProfileParts.DrawPermutation(source, permutation, 16, \"p\");\n            CauchyMatrix.Draw(source, matrix); // step D (version 3): exactly eight bounded draws, no rejection\n            rotRej += ProfileParts.DrawRotation(source, rotation);\n"),
    ("N25 wrong byte consumption order: u and v swapped in V3", V3, "var u = source.Next();\n            var v = source.Next();", "var v = source.Next();\n            var u = source.Next();"),
    ("N26 V3 draws a candidate-rejected extra byte after step D", V3, "            rounds[round] = ProfileParts.AssembleRound(source, table, permutation, rotation, matrix);", "            _ = source.Next();\n            rounds[round] = ProfileParts.AssembleRound(source, table, permutation, rotation, matrix);"),
    ("N27 version 3 not in the supported list", LIM, "SupportedGeneratorVersions => [0, 1, 2, 3];", "SupportedGeneratorVersions => [0, 1, 2];"),
    ("N28 provenance check always true (V3)", V3, "return Generate(profile.Seed.AsSpan()).Equals(profile);", "return true;"),
    ("N29 V3 fresh-seed retry cap 5", V3, "public const int MaxFreshSeedAttempts = 4;", "public const int MaxFreshSeedAttempts = 5;"),
    ("N30 V2 regression: matrices A and B drawn in the other order", V2, "aRej += DrawInvertibleMatrix(source, out var a);\n            bRej += DrawInvertibleMatrix(source, out var b);", "bRej += DrawInvertibleMatrix(source, out var b);\n            aRej += DrawInvertibleMatrix(source, out var a);"),
    ("N31 V1 regression: V1 stream label broken", HMAC, '"DCL-128/v1/profile"u8', '"DCL-128/v1/profilf"u8'),
    ("N32 V2 regression: V2 stream label broken", HMAC, '"DCL-128/v2/profile"u8', '"DCL-128/v2/profilf"u8'),
    ("N33 V1/V2 regression: shared transformation order never shuffled", PARTS, "        BoundedSampler.Shuffle(source, order);\n", ""),
    ("N34 wrong bit convention in the 128-bit basis (MSB first)", BL, "state[p / 8] = (byte)(1 << (p % 8));", "state[p / 8] = (byte)(0x80 >> (p % 8));"),
    ("N35 wrong byte convention in Pack (big-endian byte order)", BL, "v |= (UInt128)state[b] << (8 * b);", "v |= (UInt128)state[b] << (8 * (Bytes - 1 - b));"),
    ("N36 wrong byte weight (nibbles instead of bytes)", BL, "if (((x >> (8 * b)) & 0xFF) != 0)", "if (((x >> (4 * b)) & 0xFF) != 0)"),
    ("N37 transposition stores columns again", BL, "rows[o] |= UInt128.One << p;", "rows[p] |= UInt128.One << o;"),
    ("N38 exact branch search stops one total early", BL, "for (var total = 2; total <= cap; total++)\n        {\n            for (var inputSize", "for (var total = 2; total < cap; total++)\n        {\n            for (var inputSize"),
    ("N39 binary support-rank uses J instead of J^c", BL, "var rowBits = ~ExpandBytes(jm); // rows of J^c", "var rowBits = ExpandBytes(jm); // rows of J^c"),
    ("N40 128-bit invertibility accepts rank 127", BL, "internal bool IsInvertible => Rank == Bits;", "internal bool IsInvertible => Rank >= Bits - 1;"),
    ("N41 single-byte minimum reports the maximum weight", BL, "min[i] = Array.FindIndex(histogram[i], c => c > 0);", "min[i] = Array.FindLastIndex(histogram[i], c => c > 0);"),
    ("N42 rounds omit the real stage order (reversed)", BL, "        var stages = new List<IReversibleTransformation>();\n        foreach (var descriptor in round.Transformations)", "        var stages = new List<IReversibleTransformation>();\n        foreach (var descriptor in round.Transformations.Reverse())"),
]


def main():
    repo, work, dotnet = sys.argv[1], sys.argv[2], sys.argv[3]
    results_file = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "--check" else None
    if "--check" in sys.argv:
        bad = 0
        for name, rel, old, new in MUTATIONS:
            text = open(os.path.join(repo, rel), encoding="utf-8", newline="").read()
            old_text = old.replace("\n", "\r\n") if "\r\n" in text else old
            n = text.count(old_text)
            print(("OK  " if n == 1 else "BAD ") + f"{name} (occurrences={n})")
            bad += n != 1
        sys.exit(1 if bad else 0)
    if os.path.exists(work):
        shutil.rmtree(work)
    shutil.copytree(repo, work, ignore=lambda d, names: [n for n in names if n in ("bin", "obj", ".git", ".claude")])
    env = dict(os.environ)
    env["DOTNET_ROOT"] = os.path.dirname(dotnet)
    env["PATH"] = os.path.dirname(dotnet) + os.pathsep + env["PATH"]
    tests = os.path.join(work, "tests", "DCL.Cryptography.Tests")
    lines, detected = [], 0
    base = subprocess.run([dotnet, "test", "-c", "Release"], cwd=tests, env=env, capture_output=True, text=True, timeout=1800)
    bout = base.stdout + base.stderr
    bt, bf = re.search(r"total: (\d+)", bout), re.search(r"failed: (\d+)", bout)
    assert base.returncode == 0 and bt and bf and int(bf.group(1)) == 0, "baseline must be green before mutating"
    lines.append(f"BASELINE: unmutated copy green (tests={bt.group(1)}, failed=0)")
    print(lines[-1], flush=True)
    only = os.environ.get("MUT_ONLY")
    selected = [m for m in MUTATIONS if not only or m[0].split()[0] in only.split(",")]
    for name, rel, old, new in selected:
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
        elif "EQUIVALENT-MUTANT" in name:
            status = "SURVIVED (equivalent mutant: the pair im=15 can never improve the minimum, see M05_REPORT.md)"
        else:
            status = "SURVIVED"
        lines.append(f"{name}: {status} (tests={total.group(1) if total else '?'}, failed={failed.group(1) if failed else '?'}, {time.time() - started:.0f}s)")
        print(lines[-1], flush=True)
        open(path, "w", encoding="utf-8", newline="").write(original)
    equivalent = sum(1 for m in selected if "EQUIVALENT-MUTANT" in m[0])
    summary = f"DETECTED {detected} of {len(selected) - equivalent} non-equivalent mutations ({equivalent} equivalent mutant(s) excluded)"
    print(summary)
    if results_file:
        open(results_file, "w", encoding="utf-8").write("\n".join(lines + [summary]) + "\n")


if __name__ == "__main__":
    main()
