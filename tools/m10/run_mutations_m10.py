#!/usr/bin/env python3
"""Targeted mutation tests of the code that M10 added or changed (MixColumns bit-linear paths, parallel CBC decryption, result hand-over).

  python -I run_mutations_m10.py REPO WORK DOTNET [--results FILE] [--workers N] [--check] [--only ID,ID]

Same rules as tools/m08/run_mutations_m08.py, whose helpers it reuses: REPO is never modified, every edit must apply exactly once, a mutant is
DETECTED only if it builds, tests ran and at least one failed (first failing test listed). Tests run: the Encryption and Transformations namespaces.
"""
import importlib.util, os, queue, re, shutil, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("m08", os.path.join(HERE, "..", "m08", "run_mutations_m08.py"))
m08 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m08)
m07 = m08.m07

T = "src/DCL.Cryptography/Transformations/MixColumnsGf256Transformation.cs"
B = "src/DCL.Cryptography/Encryption/DclCbcEngine.cs"
K = "src/DCL.Cryptography/Encryption/ContainerCore.cs"
MUT = [
    ("X01", "bit images stored at the wrong bit index", T, "images[(8 * j) + i] = word;", "images[(8 * j) + (7 - i)] = word;"),
    ("X02", "vector path ignores bit 0 of every byte pair (shift k & 30)", T, "Vector128.ShiftRightLogical(x, k) & one", "Vector128.ShiftRightLogical(x, k & 30) & one"),
    ("X03", "scalar path: OR instead of XOR", T, "y ^= (0u - ((x >> k) & 1u)) & images[k];", "y |= (0u - ((x >> k) & 1u)) & images[k];"),
    ("X04", "only 31 of the 32 bits processed", T, "private const int Bits = 32;", "private const int Bits = 31;"),
    ("X05", "vector path never selected (scalar everywhere)", T, "Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian;", "false && BitConverter.IsLittleEndian;"),
    ("X06", "inverse uses the forward vectors", T, "Apply(state, _inverse, _inverseVectors);", "Apply(state, _inverse, _forwardVectors);"),
    ("X07", "block-length check removed before the vector path", T, "        TransformationGuard.RequireBlock(state);\n        if (!VectorPath)", "        if (!VectorPath)"),
    ("X08", "bit images built from the wrong matrix column (j and r swapped)", T, "m[(4 * r) + j], (byte)(1 << i)", "m[(4 * j) + r], (byte)(1 << i)"),
    ("P01", "chunk decrypted first block first (XOR sees plaintext)", B, "for (var i = count - 1; i >= 0; i--)", "for (var i = 0; i < count; i++)"),
    ("P02", "previous ciphertext block taken from the chunk itself", B, "(start == 0 ? iv : payload.Slice((start - 1) * BlockSize, BlockSize))", "(start == 0 ? iv : payload.Slice(start * BlockSize, BlockSize))"),
    ("P03", "private buffers not zeroed", B, "                    CryptographicOperations.ZeroMemory(buffer);\n                    releasedBuffer", "                    releasedBuffer"),
    ("P04", "results copied with the chain block", B, "buffers[k].AsSpan(BlockSize, counts[k] * BlockSize).CopyTo(", "buffers[k].AsSpan(0, counts[k] * BlockSize).CopyTo("),
    ("P05", "no checkpoint on the parallel path", B, "                    checkpoint?.Invoke(start);\n", ""),
    ("P06", "no cancellation check on the parallel path", B, "                    cancellationToken.ThrowIfCancellationRequested();\n                    counts[k]", "                    counts[k]"),
    ("P07", "worker exception not unwrapped (AggregateException escapes)", B, "ExceptionDispatchInfo.Capture(ex.InnerExceptions[0]).Throw(); // same exception type as the sequential path\n                    throw;", "throw;"),
    ("P08", "last chunk length not clamped", B, "counts[k] = Math.Min(ChunkBlocks, blocks - start);", "counts[k] = ChunkBlocks;"),
    ("P09", "parallel path also for small payloads", B, "if (w > 1 && blocks >= ParallelMinBlocks)", "if (w > 1 && blocks >= 1)"),
    ("P10", "negative worker count accepted", B, "        ArgumentOutOfRangeException.ThrowIfNegative(workers);\n", ""),
    ("R01", "pooled work buffer handed over too", K, "if (!workPooled && plaintextLength == work.Length)", "if (plaintextLength == work.Length)"),
    ("R02", "work buffer handed over with the padding (mode 2)", K, "if (!workPooled && plaintextLength == work.Length)", "if (!workPooled && plaintextLength <= work.Length)"),
    ("R03", "handed-over buffer also released (zeroed)", K, "                    result = work;\n                    work = null;\n", "                    result = work;\n"),
]


def test(tree, dotnet, env):
    d = os.path.join(tree, "tests", "DCL.Cryptography.Tests")
    b = m08.run([dotnet, "build", "-c", "Release", "-nologo", "-p:TreatWarningsAsErrors=false", "-p:RunAnalyzers=false", "-nodeReuse:false", "-p:UseSharedCompilation=false"], d, env, 300)
    if b.returncode != 0:
        return "BUILD-ERROR", "; ".join(sorted(set(re.findall(r"error \w+: [^\r\n\[]*", b.stdout)))[:2])
    exe = os.path.join(d, "bin", "Release", "net10.0", "DCL.Cryptography.Tests" + (".exe" if os.name == "nt" else ""))
    t = m08.run([exe, "-noColor", "-stopOnFail", "-namespace", "DCL.Cryptography.Tests.Encryption", "-namespace", "DCL.Cryptography.Tests.Transformations"], d, env, 600)
    m = re.search(r"Total: (\d+), Errors: (\d+), Failed: (\d+)", t.stdout)
    failed = " [FAIL]" in t.stdout or "Cancelling due to test failure" in t.stdout  # -stopOnFail can end the run before the totals are counted
    if not failed and (not m or int(m[1]) == 0):
        return "INVALID-RUN", t.stdout[-300:]
    if failed or int(m[2]) + int(m[3]) > 0:
        names = re.findall(r"^\s+DCL\.Cryptography\.Tests\.\w+\.(\S+?)(?:\(.*)? \[FAIL\]", t.stdout, re.M)
        return "DETECTED", "; ".join(list(dict.fromkeys(names))[:3])
    return "SURVIVED", m[1] + " tests"


def main():
    a = sys.argv[1:]
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d
    repo, work, dotnet = a[:3]
    only = opt("--only", None)
    chosen = [m for m in MUT if only is None or m[0] in only.split(",")]
    bad = [m[0] for m in chosen if m07.read(os.path.join(repo, m[2])).count(m07.norm(m07.read(os.path.join(repo, m[2])), m[3])) != 1]
    print(len(chosen), "mutants,", len(bad), "not applicable:", bad)
    if "--check" in a or bad:
        return 1 if bad else 0
    env = dict(os.environ, DOTNET_ROOT=os.path.dirname(dotnet), DOTNET_CLI_TELEMETRY_OPTOUT="1")
    os.makedirs(work)
    trees = []
    for i in range(int(opt("--workers", "3"))):
        t = os.path.join(work, f"tree{i}")
        for s in ("src", "tests", "docs/crypto/vectors"):
            shutil.copytree(os.path.join(repo, s), os.path.join(t, s), ignore=lambda d, n: [x for x in n if x in ("bin", "obj", "TestResults")])
        trees.append(t)
    r = test(trees[0], dotnet, env)
    print("BASELINE", *r, flush=True)
    if r[0] != "SURVIVED":
        return 2
    q, out, lock = queue.Queue(), {}, threading.Lock()
    for m in chosen:
        q.put(m)

    def worker(tree):
        while True:
            try:
                mid, desc, f, o, n = q.get_nowait()
            except queue.Empty:
                return
            t0 = time.time()
            originals = m07.apply_edits(tree, [(os.path.normpath(f), o, n)])
            try:
                st, info = test(tree, dotnet, env) if originals is not None else ("NOT-APPLIED", "")
            except subprocess.TimeoutExpired:
                st, info = "TIMEOUT", "not counted as detected"
            finally:
                for p, orig in (originals or {}).items():
                    m07.write(p, orig)
            with lock:
                out[mid] = f"{mid} | {desc} | {st} | {info} | {time.time() - t0:.0f}s"
                print(out[mid], flush=True)

    threads = [threading.Thread(target=worker, args=(t,)) for t in trees]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = [out[m[0]] for m in chosen]
    n = lambda s: sum(f"| {s} |" in x for x in lines)
    lines.append(f"TOTAL {len(lines)}, DETECTED {n('DETECTED')}, SURVIVED {n('SURVIVED')}, OTHER {len(lines) - n('DETECTED') - n('SURVIVED')}")
    print(lines[-1])
    if "--results" in a:
        m07.write(opt("--results", ""), "\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
