#!/usr/bin/env python3
"""M08 end-to-end acceptance of the real `dcl` process (not in-process tests). Windows, Linux or macOS; synthetic data only.

  python tools/m08/acceptance.py corpus DIR                      build the corpus (needs Pillow for the real JPEG, PNG and PDF)
  python tools/m08/acceptance.py run DIR WORK DCL [ARG...]       full workflow, failures, interoperability, cancellation (about one minute)
  python tools/m08/acceptance.py cross KEYFILE ENCDIR DIR DCL... decrypt containers that another platform produced
DCL is the command that starts the CLI, for example `dcl.exe` or `dotnet dcl.dll`. WORK must not exist. Exit 0 only if every check passed.
This script never opens a key file itself; that the CLI prints no key bytes is covered by the C# tests (CliBehaviourTests, CliM08Tests).
"""
import concurrent.futures as cf
import hashlib
import os
import random
import signal
import subprocess
import sys
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "..", "research", "dcl_container_reference.py")
WIN = os.name == "nt"
MIB = 1 << 20
checks, failures, lock = 0, [], threading.Lock()


def check(ok, what):
    global checks
    with lock:
        checks += 1
        if not ok:
            failures.append(what)
            print("FAIL", what, flush=True)


def sha(p):
    if not os.path.exists(p):
        return "missing"
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def corpus(d):
    from PIL import Image, ImageDraw
    os.makedirs(d)
    rnd = random.Random(8)
    img = Image.effect_noise((640, 480), 60).convert("RGB")
    ImageDraw.Draw(img).ellipse((100, 100, 500, 400), fill=(200, 30, 90))
    img.save(os.path.join(d, "photo.jpg"), quality=88)
    img.save(os.path.join(d, "image.png"))
    img.save(os.path.join(d, "document.pdf"))
    with zipfile.ZipFile(os.path.join(d, "archive.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ro.txt", "Școală, țară, înțelegere\n" * 200)
        z.writestr("data.bin", rnd.randbytes(50000))
    files = {"text.txt": ("Ședința începe la nouă. ăâîșț\r\n" * 500).encode(), "program.bin": rnd.randbytes(100001)}
    files.update({f"size-{n}": rnd.randbytes(n) for n in (0, 1, 15, 16, 17)})
    files.update({"size-1MiB": rnd.randbytes(MIB), "size-10MiB": rnd.randbytes(10 * MIB)})
    for n, b in files.items():
        with open(os.path.join(d, n), "wb") as f:
            f.write(b)


def media_ok(p, name):
    """The recovered file still opens with an ordinary reader (images need Pillow; without it only the hash is compared)."""
    if name.endswith((".jpg", ".png")):
        try:
            from PIL import Image
        except ImportError:
            return True
        with Image.open(p) as i:
            i.load()
    elif name.endswith(".zip"):
        with zipfile.ZipFile(p) as z:
            return z.testzip() is None
    elif name.endswith(".pdf"):
        with open(p, "rb") as f:
            b = f.read()
        return b.startswith(b"%PDF-") and b.rstrip().endswith(b"%%EOF")
    return True


def run(d, w, dcl):
    os.makedirs(w)

    def at(*a):
        return os.path.join(w, *a)

    def cli(*a):
        r = subprocess.run([*dcl, *a], capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout + r.stderr

    def ref(*a):
        return subprocess.run([sys.executable, "-I", REF, *a], capture_output=True, text=True).returncode

    def stamp(p):
        s = os.stat(p)
        return s.st_size, s.st_mtime_ns

    print(cli("--version")[1].strip())
    print(cli("platform")[1].strip())
    key, wrong = at("k.key"), at("wrong.key")
    check(cli("keygen", "--out", key)[0] == 0 and os.path.getsize(key) == 32, "keygen")
    check(cli("keygen", "--out", wrong)[0] == 0, "keygen 2")
    before = stamp(key)
    check(cli("keygen", "--out", key)[0] == 5 and stamp(key) == before, "keygen refuses an existing file")
    if not WIN:
        check(os.stat(key).st_mode & 0o777 == 0o600, "key mode 0600")
    os.makedirs(at("enc"))
    os.makedirs(at("dec"))
    names = sorted(os.listdir(d))
    originals = {n: (sha(os.path.join(d, n)), stamp(os.path.join(d, n))) for n in names}

    def one(case):
        n, mode, aead = case
        src, tag = os.path.join(d, n), f"{n}.{mode}.{aead}"
        want = originals[n][0]
        c, o = at("enc", tag + ".dcl"), at("dec", tag)
        r = [cli("encrypt", "--key", key, "--in", src, "--out", c, "--mode", mode, "--aead", aead),
             cli("verify", "--key", key, "--in", c),
             cli("inspect", "--key", key, "--in", c),
             cli("decrypt", "--key", key, "--in", c, "--out", o)]
        codes = [x[0] for x in r]
        check(codes == [0] * 4 and "status: AUTHENTICATED" in r[2][1] and sha(o) == want and media_ok(o, n), f"round trip {tag}: {codes}")
        size = os.path.getsize(src)
        check(os.path.getsize(c) == 112 + (size if mode == "aead" else (size // 16 + 1) * 16), "size " + tag)
        if size > MIB:
            return
        with open(c, "rb") as f:
            good = f.read()
        bad = {"flip-tag": (good[:-1] + bytes([good[-1] ^ 1]), 4), "flip-salt": (good[:12] + bytes([good[12] ^ 1]) + good[13:], 4),
               "cut": (good[:-1], 3), "version": (good[:5] + b"\x02" + good[6:], 3)}
        for name, (b, code) in bad.items():
            q, x = at("enc", tag + "." + name), at("dec", tag + "." + name)
            with open(q, "wb") as f:
                f.write(b)
            got = cli("decrypt", "--key", key, "--in", q, "--out", x)[0]
            check(got == code and not os.path.exists(x), f"{name} {tag}: exit {got}")
        x = at("dec", tag + ".wrong")
        check(cli("decrypt", "--key", wrong, "--in", c, "--out", x)[0] == 4 and not os.path.exists(x), "wrong key " + tag)
        check(cli("decrypt", "--key", key, "--in", c, "--out", o)[0] == 5 and sha(o) == want, "existing output " + tag)
        if size <= (MIB if mode == "aead" else 100):  # the pure Python cipher is slow
            x, y, z = at("dec", tag + ".ref"), at("enc", tag + ".fromref"), at("dec", tag + ".fromref")
            check(ref("decrypt", key, c, x) == 0 and sha(x) == want, "reference reads " + tag)
            check(ref("encrypt", key, src, y, "--mode", "1" if mode == "aead" else "2", "--aead", "1" if aead == "aes" else "2") == 0, "reference writes " + tag)
            check(cli("decrypt", "--key", key, "--in", y, "--out", z)[0] == 0 and sha(z) == want, "dcl reads reference file " + tag)

    cases = [(n, m, a) for n in names for m in ("aead", "dcl") for a in ("aes", "chacha")]
    cases.sort(key=lambda c: -os.path.getsize(os.path.join(d, c[0])) * (c[1] == "dcl"))
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(one, cases))
    print(len(cases), "round trips (file x mode x algorithm)")
    check({n: (sha(os.path.join(d, n)), stamp(os.path.join(d, n))) for n in names} == originals, "originals unchanged")
    check(not [n for s in ("enc", "dec") for n in os.listdir(at(s)) if n.startswith(".dcl-")], "no temporary files left")

    # limits, standard mode
    big, c, o = at("max.bin"), at("max.dcl"), at("max.out")
    with open(big, "wb") as f:
        f.write(os.urandom(MIB) * 64)
    want = sha(big)
    check(cli("encrypt", "--key", key, "--in", big, "--out", c)[0] == 0 and cli("decrypt", "--key", key, "--in", c, "--out", o)[0] == 0 and sha(o) == want, "64 MiB round trip")
    with open(big, "ab") as f:
        f.write(b"x")
    check(cli("encrypt", "--key", key, "--in", big, "--out", at("over.dcl"))[0] == 2 and not os.path.exists(at("over.dcl")), "64 MiB + 1 refused")

    # cancellation: interrupt real processes at many moments; afterwards there is either the complete output or nothing
    os.makedirs(at("cancel"))
    signals = [signal.CTRL_BREAK_EVENT] if WIN else [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]
    options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WIN else {}
    t0 = time.perf_counter()
    cli("decrypt", "--key", key, "--in", c, "--out", at("timing"))
    span = time.perf_counter() - t0
    codes, completed = {}, 0
    for i in range(36):
        x = at("cancel", f"o{i}")
        p = subprocess.Popen([*dcl, "decrypt", "--key", key, "--in", c, "--out", x], stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
        time.sleep(span * (0.35 + 0.65 * i / 35))
        if p.poll() is None:
            p.send_signal(signals[i % len(signals)])
        p.communicate(timeout=60)
        # 130 = nothing was written, 0 = the output is complete; another code only if the default signal action ended the process outside the guarded part
        check(p.returncode != 130 or not os.path.exists(x), f"exit 130 with an output {i}")
        check(p.returncode != 0 or os.path.exists(x), f"exit 0 without an output {i}")
        codes[p.returncode] = codes.get(p.returncode, 0) + 1
        left = [n for n in os.listdir(at("cancel")) if n.startswith(".dcl-")]
        check(not left, f"temporary file left after cancellation {i}: {left}")
        if os.path.exists(x):
            completed += 1
            check(sha(x) == want, f"partial output after cancellation {i}")
        else:
            check(p.returncode != 0, f"cancelled run {i} reported success")
    check(codes.get(130, 0) >= 3, f"the handler was exercised: {codes}")
    print(f"cancellation: 36 runs, exit codes {codes}, {completed} complete outputs, {36 - completed} without output")


def cross(key, enc, d, dcl):
    out = enc.rstrip("/\\") + "-crossdec"
    os.makedirs(out)
    names = [n for n in sorted(os.listdir(enc)) if n.endswith(".dcl")]

    def one(n):
        x = os.path.join(out, n)
        r = subprocess.run([*dcl, "decrypt", "--key", key, "--in", os.path.join(enc, n), "--out", x], capture_output=True)
        check(r.returncode == 0 and sha(x) == sha(os.path.join(d, n.rsplit(".", 3)[0])), "cross " + n)

    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(one, names))
    check(len(names) > 0, "no containers found")
    print(f"cross-platform decrypt: {len(names)} containers")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["corpus"]:
        corpus(a[1])
    elif a[:1] == ["run"]:
        run(a[1], a[2], a[3:])
    elif a[:1] == ["cross"]:
        cross(a[1], a[2], a[3], a[4:])
    else:
        sys.exit(__doc__)
    print(f"CHECKS {checks}, FAILED {len(failures)}")
    sys.exit(1 if failures else 0)
