#!/usr/bin/env python3
"""Focused mutation tests for the M06 components: generator V4, ColumnCompletePermutation, GenerationStatisticsV4, ByteSupportTrailAnalyzer/ByteLayer, ProfileLimits and the stream cap (standard library only).

Usage:  python run_mutations_m06.py <repo-root> <work-dir> <dotnet-executable> [results-file] [--workers N] [--check]

Pattern (as run_mutations_m04/m05): the real repository is never modified. The script makes up to N (max 3) isolated copies of the tree (without .git, bin, obj, TestResults, .claude),
builds an unmutated copy and requires the default suite to be green (baseline), then for every mutation applies ONE textual change to exactly one occurrence, runs
`dotnet build -c Release` and `dotnet test -c Release --no-build` (from tests/DCL.Cryptography.Tests) and restores the file.
DETECTED = the mutant builds, the run really executed (a 'total:' line) and at least one test failed. BUILD-ERROR / INVALID-RUN / TIMEOUT / NOT-APPLIED are never counted as detected.
A mutant that survives is only called EQUIVALENT if it is listed in EQUIVALENT with a written argument; every other survivor is a TEST GAP (see m06_proposed_tests.cs.txt).
--check only verifies that every mutation applies exactly once. MUT_ONLY=V01,C03 restricts the run.
"""
import os, re, shutil, subprocess, sys, threading, time, queue

G = r"src\DCL.Cryptography\Generation"
A = r"src\DCL.Cryptography\Analysis"
V4 = G + r"\CipherProfileGeneratorV4.cs"
CC = G + r"\ColumnCompletePermutation.cs"
ST = G + r"\GenerationStatisticsV4.cs"
BA = A + r"\ByteSupportTrailAnalyzer.cs"
HM = G + r"\HmacSha256ByteStream.cs"
LIM = r"src\DCL.Cryptography\Domain\ProfileLimits.cs"
VALID_CALL = "new ProfileValidator().Validate(profile).ThrowIfInvalid();"

MUTATIONS = [
    # ---- generator V4 (V01..V30) ----
    ("V01 version constant 4 -> 3", V4, "public const ushort Version = 4;", "public const ushort Version = 3;"),
    ("V02 round count 8 -> 7", V4, "public const int RoundCount = 8;", "public const int RoundCount = 7;"),
    ("V03 TransformationsPerRound 5 -> 4", V4, "public const int TransformationsPerRound = 5;", "public const int TransformationsPerRound = 4;"),
    ("V04 fresh-seed attempts 4 -> 5", V4, "public const int MaxFreshSeedAttempts = 4;", "public const int MaxFreshSeedAttempts = 5;"),
    ("V05 fresh-seed attempts 4 -> 3", V4, "public const int MaxFreshSeedAttempts = 4;", "public const int MaxFreshSeedAttempts = 3;"),
    ("V06 retry filter catches every exception", V4, "catch (ProfileGenerationException) when (attempt < MaxFreshSeedAttempts)", "catch (Exception) when (attempt < MaxFreshSeedAttempts)"),
    ("V07 V4 label equals the V3 label", HM, '"DCL-128/v4/profile"u8', '"DCL-128/v3/profile"u8'),
    ("V08 V4 label typo", HM, '"DCL-128/v4/profile"u8', '"DCL-128/v4/profilf"u8'),
    ("V09 Generate(seed) uses LabelV3", V4, "return Generate(snapshot, new HmacSha256ByteStream(snapshot, HmacSha256ByteStream.LabelV4), out _);", "return Generate(snapshot, new HmacSha256ByteStream(snapshot, HmacSha256ByteStream.LabelV3), out _);"),
    ("V10 GenerateFresh uses the V1 label", V4, "seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.LabelV4));", "seed => new HmacSha256ByteStream(seed, HmacSha256ByteStream.Label));"),
    ("V11 provenance ignores the generator version", V4, "if (profile.GeneratorVersion != Version || profile.Seed.Length != SeedLength)", "if (profile.Seed.Length != SeedLength)"),
    ("V12 provenance ignores the seed length", V4, "if (profile.GeneratorVersion != Version || profile.Seed.Length != SeedLength)", "if (profile.GeneratorVersion != Version)"),
    ("V13 provenance always true", V4, "return regenerate(profile.Seed.AsSpan().ToArray()).Equals(profile);", "return true;"),
    ("V14 provenance returns true when regeneration throws", V4, "catch (ProfileGenerationException)\n        {\n            return false;", "catch (ProfileGenerationException)\n        {\n            return true;"),
    ("V15 matrices A and B drawn in the other order", V4, "aRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var a);\n            bRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);", "bRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);\n            aRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var a);"),
    ("V16 bytes u and v swapped", V4, "var u = source.Next();\n            var v = source.Next();", "var v = source.Next();\n            var u = source.Next();"),
    ("V17 rotation drawn before the permutation", V4, "            ColumnCompletePermutation.Draw(source, permutation); // step B (version 4): exactly 24 bounded draws, no rejection\n            rotRej += DrawAlignedRotation(source, rotation); // step C (version 4): 8 * Sample(4) per word, all-zero rejected\n", "            rotRej += DrawAlignedRotation(source, rotation); // step C (version 4): 8 * Sample(4) per word, all-zero rejected\n            ColumnCompletePermutation.Draw(source, permutation); // step B (version 4): exactly 24 bounded draws, no rejection\n"),
    ("V18 Cauchy drawn before the rotation", V4, "            rotRej += DrawAlignedRotation(source, rotation); // step C (version 4): 8 * Sample(4) per word, all-zero rejected\n            CauchyMatrix.Draw(source, matrix); // step D: exactly eight bounded draws, no rejection\n", "            CauchyMatrix.Draw(source, matrix); // step D: exactly eight bounded draws, no rejection\n            rotRej += DrawAlignedRotation(source, rotation); // step C (version 4): 8 * Sample(4) per word, all-zero rejected\n"),
    ("V19 extra byte consumed before the order shuffle", V4, "            rounds[round] = ProfileParts.AssembleRound(", "            _ = source.Next();\n            rounds[round] = ProfileParts.AssembleRound("),
    ("V20 final profile validation dropped", V4, VALID_CALL, ""),
    ("V21 rotation rejections not counted in the statistics", V4, "rotRej += DrawAlignedRotation(source, rotation);", "DrawAlignedRotation(source, rotation);"),
    ("V22 matrix A rejections counted as B", V4, "bRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);", "aRej += CipherProfileGeneratorV2.DrawInvertibleMatrix(source, out var b);"),
    ("V23 statistics report blocks as the consumed bytes", V4, "source.BlocksProduced, source.BytesConsumed);", "source.BlocksProduced, source.BlocksProduced);"),
    ("V24 rotation multiplier 8 -> 4", V4, "(byte)(8 * BoundedSampler.Sample(source, 4))", "(byte)(4 * BoundedSampler.Sample(source, 4))"),
    ("V25 rotation multiplier 8 -> 1", V4, "(byte)(8 * BoundedSampler.Sample(source, 4))", "(byte)(1 * BoundedSampler.Sample(source, 4))"),
    ("V26 rotation draw range 4 -> 3 (amount 24 never drawn)", V4, "(byte)(8 * BoundedSampler.Sample(source, 4))", "(byte)(8 * BoundedSampler.Sample(source, 3))"),
    ("V27 all-zero rotation accepted (no rejection)", V4, 'if (ProfileValidator.CheckRotations(destination, "r") is null)', 'if (ProfileValidator.CheckRotations(destination, "r") is null || attempt >= 0)'),
    ("V28 only three rotation words drawn", V4, "for (var i = 0; i < 4; i++)\n            {\n                destination[i] = (byte)(8", "for (var i = 0; i < 3; i++)\n            {\n                destination[i] = (byte)(8"),
    ("V29 candidate cap 128 -> 127", V4, "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;", "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts - 1;"),
    ("V30 candidate cap 128 -> 129", V4, "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts;", "public const int MaxCandidateAttempts = ProfileParts.MaxCandidateAttempts + 1;"),
    ("V31 rejected-candidate count off by one", V4, "return attempt;\n            }\n        }\n\n        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);\n    }\n\n    private static void RequireSeedLength", "return attempt + 1;\n            }\n        }\n\n        throw new ProfileGenerationException(ProfileGenerationFailure.CandidateCapExceeded);\n    }\n\n    private static void RequireSeedLength"),
    ("V32 seed length check accepts longer seeds", V4, "if (seed.Length != SeedLength)", "if (seed.Length < SeedLength)"),
    ("V33 stream cap 65_536 -> 65_535 blocks", HM, "internal const int MaxBlocks = 65_536;", "internal const int MaxBlocks = 65_535;"),
    ("V34 stream cap 65_536 -> 65_537 blocks", HM, "internal const int MaxBlocks = 65_536;", "internal const int MaxBlocks = 65_537;"),
    ("V35 version 4 not in the supported list", LIM, "SupportedGeneratorVersions => [0, 1, 2, 3, 4];", "SupportedGeneratorVersions => [0, 1, 2, 3];"),
    ("V36 version 5 wrongly supported", LIM, "SupportedGeneratorVersions => [0, 1, 2, 3, 4];", "SupportedGeneratorVersions => [0, 1, 2, 3, 4, 5];"),
    # ---- column-complete permutation (C01..C16) ----
    ("C01 destination length check dropped", CC, "if (permutation.Length != Size)\n        {\n            throw", "if (permutation.Length < 0)\n        {\n            throw"),
    ("C02 shuffle range 4 - i -> 3 - i", CC, "var j = i + BoundedSampler.Sample(source, 4 - i);", "var j = i + BoundedSampler.Sample(source, 3 - i);"),
    ("C03 shuffle runs two draws instead of three", CC, "for (var i = 0; i < 3; i++)\n        {\n            var j", "for (var i = 0; i < 2; i++)\n        {\n            var j"),
    ("C04 shuffle swap target not offset by i", CC, "var j = i + BoundedSampler.Sample(source, 4 - i);", "var j = BoundedSampler.Sample(source, 4 - i);"),
    ("C05 only three sigma shuffles", CC, "for (var c = 0; c < 4; c++)\n        {\n            ShuffleFour(source, sigma.Slice(4 * c, 4));", "for (var c = 0; c < 3; c++)\n        {\n            ShuffleFour(source, sigma.Slice(4 * c, 4));"),
    ("C06 sigma shuffles assigned to the columns in reverse", CC, "ShuffleFour(source, sigma.Slice(4 * c, 4));", "ShuffleFour(source, sigma.Slice(4 * (3 - c), 4));"),
    ("C07 only three src shuffles", CC, "for (var o = 0; o < 4; o++)\n        {\n            ShuffleFour(source, src);", "for (var o = 0; o < 3; o++)\n        {\n            ShuffleFour(source, src);"),
    ("C08 inverse lookup compares sigma with the wrong output column", CC, "if (sigma[4 * c + k] == o)", "if (sigma[4 * c + k] == (o ^ 1))"),
    ("C09 permutation slot layout transposed", CC, "permutation[4 * o + s] = (byte)(4 * c + j);", "permutation[4 * s + o] = (byte)(4 * c + j);"),
    ("C10 src order read backwards", CC, "var c = src[s];", "var c = src[3 - s];"),
    ("C11 EQUIVALENT-MUTANT inverse lookup keeps the first match instead of the last", CC, "if (sigma[4 * c + k] == o)\n                    {\n                        j = k;", "if (sigma[4 * c + k] == o && j < 0)\n                    {\n                        j = k;"),
    ("C12 EQUIVALENT-MUTANT count test != 1 relaxed to > 1", CC, "if (count != 1)", "if (count > 1)"),
    ("C13 permutation-of-0..15 duplicate check dropped", CC, "if (value >= Size || seen[value])", "if (value >= Size)"),
    ("C14 range check dropped (only duplicates)", CC, "if (value >= Size || seen[value])", "if (seen[value])"),
    ("C15 output column of byte i taken as i % 4", CC, "counts[4 * (permutation[i] / 4) + i / 4]++;", "counts[4 * (permutation[i] / 4) + i % 4]++;"),
    ("C16 input column of byte taken as value % 4", CC, "counts[4 * (permutation[i] / 4) + i / 4]++;", "counts[4 * (permutation[i] % 4) + i / 4]++;"),
    ("C17 identity permutation accepted by the check", CC, "if (permutation.Length != Size)\n        {\n            return false;", "if (permutation.Length != Size)\n        {\n            return false;\n        }\n\n        var isIdentity = true;\n        for (var q = 0; q < permutation.Length; q++) { isIdentity &= permutation[q] == q; }\n        if (isIdentity)\n        {\n            return true;"),
    # ---- byte-support analyser (A01..A33) ----
    ("A01 alignment test % 8 -> % 4", BA, "if (rotation[w] % 8 != 0)", "if (rotation[w] % 4 != 0)"),
    ("A02 rotation direction reversed", BA, "(byte)((4 * w) + ((k - m + 4) % 4))", "(byte)((4 * w) + ((k + m) % 4))"),
    ("A03 rotation byte count / 8 -> / 16", BA, "var m = rotation[w] / 8;", "var m = rotation[w] / 16;"),
    ("A04 composition order reversed", BA, "r[i] = first[second[i]];", "r[i] = second[first[i]];"),
    ("A05 after-permutation composed in reverse", BA, "after = Compose(after, stage);", "after = Compose(stage, after);"),
    ("A06 before-permutation composed in reverse", BA, "before = Compose(before, stage);", "before = Compose(stage, before);"),
    ("A07 non-aligned rotations no longer return null", BA, "if (d.Type == TransformationType.RotateWords32 && stage is null)", "if (d.Type == TransformationType.RotateWords32 && stage is null && false)"),
    ("A08 layers without a mixing stage accepted", BA, "return seenMix ? new ByteLayer(before, after) : null;", "return new ByteLayer(before, after);"),
    ("A09 MDS bound 5 -> 4", BA, "var need = 5 - int.PopCount(n);", "var need = 4 - int.PopCount(n);"),
    ("A10 MDS bound 5 -> 6", BA, "var need = 5 - int.PopCount(n);", "var need = 6 - int.PopCount(n);"),
    ("A11 popcount >= need becomes > need", BA, "int.PopCount(j) >= need", "int.PopCount(j) > need"),
    ("A12 zero nibble may produce a one-byte output", BA, "options[0] = [0];", "options[0] = [0, 1];"),
    ("A13 option range 1..15 -> 1..14", BA, "Enumerable.Range(1, 15)", "Enumerable.Range(1, 14)"),
    ("A14 PermuteMask applies the inverse permutation", BA, "r |= ((mask >> p[i]) & 1) << i;", "r |= ((mask >> i) & 1) << p[i];"),
    ("A15 empty first-round pattern allowed", BA, "for (var m = 1; m < Masks; m++)\n        {\n            f[m] = int.PopCount(m);", "for (var m = 0; m < Masks; m++)\n        {\n            f[m] = int.PopCount(m);"),
    ("A16 pattern space 2^16 -> 2^15", BA, "private const int Masks = 1 << 16;", "private const int Masks = 1 << 15;"),
    ("A17 unreachable-state skip removed", BA, "if (f[m] == int.MaxValue)\n                {\n                    continue;\n                }", ""),
    ("A18 nibble 1 mask & 15 -> & 7", BA, "var o1 = NibbleOptions[(y >> 4) & 15];", "var o1 = NibbleOptions[(y >> 4) & 7];"),
    ("A19 output nibble 3 shifted by 11", BA, "(d << 12)", "(d << 11)"),
    ("A20 input permutation uses PermutationAfter", BA, "var y = PermuteMask(m, layer.PermutationBefore);", "var y = PermuteMask(m, layer.PermutationAfter);"),
    ("A21 output permutation uses PermutationBefore", BA, "var z = PermuteMask(a | (b << 4) | (c << 8) | (d << 12), layer.PermutationAfter);", "var z = PermuteMask(a | (b << 4) | (c << 8) | (d << 12), layer.PermutationBefore);"),
    ("A22 cost of the next round ignored", BA, "var cost = f[m] + int.PopCount(z);", "var cost = f[m];"),
    ("A23 cost counts the input pattern again instead of the output", BA, "var cost = f[m] + int.PopCount(z);", "var cost = f[m] + int.PopCount(m);"),
    ("A24 EQUIVALENT-MUTANT(Minimum) ties replaced (<= instead of <)", BA, "if (cost < next[z])", "if (cost <= next[z])"),
    ("A25 parent pointer wrong", BA, "parent[z] = (ushort)m;", "parent[z] = (ushort)(m ^ 1);"),
    ("A26 best pattern is the maximum instead of the minimum", BA, "if (f[m] < f[best])", "if (f[m] > f[best] && f[m] != int.MaxValue)"),
    ("A27 chain reconstruction indexes the wrong pattern", BA, "patterns[r] = parents[r][patterns[r + 1]];", "patterns[r] = parents[r][patterns[r]];"),
    ("A28 last pattern not stored", BA, "patterns[layers.Count] = (ushort)best;", "patterns[layers.Count] = 0;"),
    ("A29 lemma pairs overlap (step 1 instead of 2)", BA, "for (var r = 0; r + 1 < rounds; r += 2)", "for (var r = 0; r + 1 < rounds; r += 1)"),
    ("A30 lemma loop bound off by one (r < rounds)", BA, "for (var r = 0; r + 1 < rounds; r += 2)", "for (var r = 0; r < rounds; r += 2)"),
    ("A31 unpaired round contributes 0", BA, "return total + (rounds % 2);", "return total;"),
    ("A32 unpaired round contributes 1 always", BA, "return total + (rounds % 2);", "return total + 1;"),
    ("A33 null layers not rejected", BA, "ArgumentNullException.ThrowIfNull(layers);", ""),
    ("A34 null round not rejected", BA, "ArgumentNullException.ThrowIfNull(round);", ""),
    ("A35 initial minimum pattern index best = 1 -> 2", BA, "var best = 1;", "var best = 2;"),
    ("A36 first-round patterns weighted by 2", BA, "f[m] = int.PopCount(m);", "f[m] = 2 * int.PopCount(m);"),
    ("A37 stats record drops nothing: statistics field order swapped (rotation count first)", ST, "int MatrixARejections,\n    int MatrixBRejections,", "int MatrixBRejections,\n    int MatrixARejections,"),
    # ---- independent review (N01..N10) ----
    ("N01 lemma bound adds branchNumbers[0] instead of branchNumbers[r]", BA, "total += branchNumbers[r];", "total += branchNumbers[0];"),
    ("N02 BlocksProduced statistic replaced by the bytes-consumed value", V4, "source.BlocksProduced, source.BytesConsumed);", "(int)source.BytesConsumed, source.BytesConsumed);"),
    ("N09a label-length limit 64 -> 65 in the constructor", HM, "ThrowIfGreaterThan(label.Length, 64);\n", "ThrowIfGreaterThan(label.Length, 65);\n"),
    ("N09b label-length limit 64 -> 65 in ComputeBlock", HM, "ThrowIfGreaterThan(label.Length, 64); // bounds", "ThrowIfGreaterThan(label.Length, 65); // bounds"),
    ("N10 maxBlocks lower bound ThrowIfLessThan(maxBlocks, 1) -> 0", HM, "ThrowIfLessThan(maxBlocks, 1);", "ThrowIfLessThan(maxBlocks, 0);"),
]

# name prefix -> written argument, decided after the first full run (see m06_mutations_summary.md)
EQUIVALENT = {
    "C11": "sigma_c is a permutation of 0..3, so exactly one k satisfies sigma[4c+k] == o; 'first match' and 'last match' coincide",
    "C12": "the 16 counts sum to 16 (one increment per byte); if none exceeds 1 then every count is exactly 1 by pigeonhole, so '> 1' and '!= 1' accept the same inputs",
    "A15": "f[0] is written but never read: the layer loop and the final minimum loop start at m = 1",
    "A24": "equal-cost ties only change which optimal chain is stored in parent[]; the Minimum value is unchanged (equivalent only with respect to Minimum: the reported Patterns can differ, though they remain an optimal chain)",
    "A35": "best only seeds the strict < scan; the Minimum value is unchanged (equivalent only with respect to Minimum: for ties the reported Patterns can differ, still an optimal chain)",
}


def read(p):
    return open(p, encoding="utf-8", newline="").read()


def write(p, t):
    open(p, "w", encoding="utf-8", newline="").write(t)


def norm(original, s):
    return s.replace("\n", "\r\n") if "\r\n" in original else s


def run_tests(dotnet, tests, env, build_timeout=600, test_timeout=300):
    b = subprocess.run([dotnet, "build", "-c", "Release", "-nologo"], cwd=tests, env=env, capture_output=True, text=True, timeout=build_timeout)
    bout = b.stdout + b.stderr
    if b.returncode != 0 or re.search(r"error (CS|xUnit|CA|IDE)\d+", bout):
        return "BUILD-ERROR", None, None, bout
    t = subprocess.run([dotnet, "test", "-c", "Release", "--no-build"], cwd=tests, env=env, capture_output=True, text=True, timeout=test_timeout)
    out = t.stdout + t.stderr
    total, failed = re.search(r"total: (\d+)", out), re.search(r"failed: (\d+)", out)
    if not total:
        return "INVALID-RUN", None, None, out
    if t.returncode != 0 and failed and int(failed.group(1)) > 0:
        return "DETECTED", total.group(1), failed.group(1), out
    return "SURVIVED", total.group(1), failed.group(1) if failed else "?", out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    workers = 1
    if "--workers" in sys.argv:
        workers = max(1, min(3, int(sys.argv[sys.argv.index("--workers") + 1])))
        args = [a for a in args if a != str(workers)]
    repo, work, dotnet = args[0], args[1], args[2]
    results_file = args[3] if len(args) > 3 else None
    only = os.environ.get("MUT_ONLY")
    selected = [m for m in MUTATIONS if not only or m[0].split()[0] in only.split(",")]
    if "--check" in sys.argv:
        bad = 0
        for name, rel, old, new in selected:
            text = read(os.path.join(repo, rel))
            n = text.count(norm(text, old))
            print(("OK  " if n == 1 else "BAD ") + f"{name} (occurrences={n})")
            bad += n != 1
        print(f"{len(selected)} mutations, {bad} not applicable")
        sys.exit(1 if bad else 0)
    ignore = lambda d, names: [n for n in names if n in ("bin", "obj", ".git", ".claude", "TestResults")]
    trees = []
    for i in range(workers):
        t = os.path.join(work, "tree" if i == 0 else f"tree{i + 1}")
        if os.path.exists(t):
            shutil.rmtree(t)
        shutil.copytree(repo, t, ignore=ignore)
        trees.append(t)
    extra = os.environ.get("EXTRA_TEST")  # optional: copy the proposed test file into every tree (the REAL tests dir is never touched)
    if extra:
        for t in trees:
            shutil.copy(extra, os.path.join(t, "tests", "DCL.Cryptography.Tests", "Generation", "M06ProposedTests.cs"))
    env = dict(os.environ)
    env["DOTNET_ROOT"] = os.path.dirname(dotnet)
    env["PATH"] = os.path.dirname(dotnet) + os.pathsep + env["PATH"]
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    tests = lambda t: os.path.join(t, "tests", "DCL.Cryptography.Tests")
    status, total, failed, out = run_tests(dotnet, tests(trees[0]), env, 1200, 900)
    assert status == "SURVIVED" and failed == "0", "baseline must be green before mutating: " + status + out[-2000:]
    log = [f"BASELINE: unmutated copy green (tests={total}, failed=0)"]
    print(log[0], flush=True)
    for t in trees[1:]:  # warm up: build once so incremental builds work in every copy
        run_tests(dotnet, tests(t), env, 1200, 900)
    q, results, lock = queue.Queue(), {}, threading.Lock()
    for m in selected:
        q.put(m)

    def worker(tree):
        while True:
            try:
                name, rel, old, new = q.get_nowait()
            except queue.Empty:
                return
            path = os.path.join(tree, rel)
            original = read(path)
            if original.count(norm(original, old)) != 1:
                line = f"{name}: NOT-APPLIED"
            else:
                write(path, original.replace(norm(original, old), norm(original, new), 1))
                started = time.time()
                try:
                    st, tot, fail, out = run_tests(dotnet, tests(tree), env)
                    if st == "SURVIVED":
                        key = name.split()[0]
                        st = f"SURVIVED (equivalent mutant: {EQUIVALENT[key]})" if key in EQUIVALENT else "SURVIVED (TEST GAP)"
                    line = f"{name}: {st} (tests={tot}, failed={fail}, {time.time() - started:.0f}s)"
                except subprocess.TimeoutExpired:
                    line = f"{name}: TIMEOUT (not counted as detected)"
                finally:
                    write(path, original)
            with lock:
                results[name] = line
                print(line, flush=True)

    threads = [threading.Thread(target=worker, args=(t,)) for t in trees]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = log + [results[m[0]] for m in selected]
    detected = sum(1 for l in lines if ": DETECTED" in l)
    survived = [l for l in lines if ": SURVIVED" in l]
    other = [l for l in lines if re.search(r": (BUILD-ERROR|INVALID-RUN|TIMEOUT|NOT-APPLIED)", l)]
    summary = f"TOTAL {len(selected)}, DETECTED {detected}, SURVIVED {len(survived)} (equivalent {sum('equivalent' in l for l in survived)}, test gap {sum('TEST GAP' in l for l in survived)}), NOT COUNTED {len(other)}"
    print(summary)
    if results_file:
        write(results_file, "\n".join(lines + [summary]) + "\n")


if __name__ == "__main__":
    main()
