#!/usr/bin/env python3
"""Independent reference implementation of the DCL-128 profile generator, version 2, plus exact S-box analysis (standard library only).

Usage:
  python -I dcl_generator_v2_oracle.py                 -> prints the three reference vectors as JSON
  python -I dcl_generator_v2_oracle.py <seed-hex>      -> prints one vector
  python -I dcl_generator_v2_oracle.py --study         -> CSV of the 1,000 M03 seeds (V2 fingerprints, orders, rejections)
  python -I dcl_generator_v2_oracle.py --holdout       -> same for the 128 M04 holdout seeds
  python -I dcl_generator_v2_oracle.py --analysis      -> V1 and V2 metric distributions over the M03 seeds (JSON), plus controls
  python -I dcl_generator_v2_oracle.py --selftest      -> checks AES S-box, DDT/LAT/NL of AES, identity controls, affine invariants

Written from GENERATOR_V2_SPECIFICATION.md. It shares no code with the C# implementation.
S_V2(x) = B(AES(A(x) ^ u)) ^ v ; matrices are 8 row masks, output bit i = parity(row[i] & input).
"""
import hashlib, hmac, json, struct, sys
from collections import Counter

LABEL_V1 = b"DCL-128/v1/profile"
LABEL_V2 = b"DCL-128/v2/profile"
MAX_BLOCKS = 65536
MAX_SAMPLE_ATTEMPTS = 1024
MAX_CANDIDATES = 128


class GenerationError(Exception):
    pass


class Stream:
    def __init__(self, seed, label):
        if len(seed) != 32:
            raise ValueError("seed must have 32 bytes")
        self.seed, self.label, self.counter, self.buf, self.pos = bytes(seed), label, 0, b"", 0

    def byte(self):
        if self.pos == len(self.buf):
            if self.counter >= MAX_BLOCKS:
                raise GenerationError("stream exhausted")
            self.buf = hmac.new(self.seed, self.label + struct.pack(">I", self.counter) + b"\x01", hashlib.sha256).digest()
            self.counter += 1
            self.pos = 0
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def sample(self, n):
        limit = (256 // n) * n
        for _ in range(MAX_SAMPLE_ATTEMPTS):
            x = self.byte()
            if x < limit:
                return x % n
        raise GenerationError("sample exhausted")

    def shuffled(self, n):
        a = list(range(n))
        for i in range(n - 1, 0, -1):
            j = self.sample(i + 1)
            a[i], a[j] = a[j], a[i]
        return a


# ---------- GF(2^8) and the AES S-box derived from its definition (FIPS 197 section 5.1.1) ----------
def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def ginv(a):
    return 0 if a == 0 else next(b for b in range(1, 256) if gmul(a, b) == 1)


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_aes():
    t = []
    for x in range(256):
        i = ginv(x)
        t.append(i ^ _rotl8(i, 1) ^ _rotl8(i, 2) ^ _rotl8(i, 3) ^ _rotl8(i, 4) ^ 0x63)
    return t


AES = _build_aes()

def parity(x):
    return bin(x).count("1") & 1


# ---------- binary matrices ----------
def rank8(rows):
    r = list(rows)
    rank = 0
    for bit in range(8):
        piv = next((i for i in range(rank, 8) if (r[i] >> bit) & 1), None)
        if piv is None:
            continue
        r[rank], r[piv] = r[piv], r[rank]
        for i in range(8):
            if i != rank and (r[i] >> bit) & 1:
                r[i] ^= r[rank]
        rank += 1
    return rank


def apply(rows, x):
    return sum(parity(rows[i] & x) << i for i in range(8))


def affine_sbox(a, u, b, v):
    return [apply(b, AES[apply(a, x) ^ u]) ^ v for x in range(256)]


# ---------- generator V2 ----------
def _invertible4(m):
    a = [m[4 * r:4 * r + 4] for r in range(4)]
    for c in range(4):
        piv = next((r for r in range(c, 4) if a[r][c]), None)
        if piv is None:
            return False
        a[c], a[piv] = a[piv], a[c]
        inv = ginv(a[c][c])
        a[c] = [gmul(inv, x) for x in a[c]]
        for r in range(4):
            if r != c and a[r][c]:
                f = a[r][c]
                a[r] = [x ^ gmul(f, y) for x, y in zip(a[r], a[c])]
    return True


def draw_binary_matrix(s):
    """Returns (rows, rejections). Up to 128 candidates of 8 raw bytes; accepted iff rank 8."""
    for attempt in range(MAX_CANDIDATES):
        rows = [s.byte() for _ in range(8)]
        if rank8(rows) == 8:
            return rows, attempt
    raise GenerationError("binary matrix cap")


def generate_v2(seed):
    s = Stream(seed, LABEL_V2)
    stats = {"matrix_a": 0, "matrix_b": 0, "permutation": 0, "rotation": 0, "matrix": 0}
    rounds, tables = [], []
    for _ in range(8):
        a, ra = draw_binary_matrix(s)
        b, rb = draw_binary_matrix(s)
        u, v = s.byte(), s.byte()
        stats["matrix_a"] += ra
        stats["matrix_b"] += rb
        sub = affine_sbox(a, u, b, v)
        tables.append(sub)
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("permutation cap")
            perm = s.shuffled(16)
            if perm != list(range(16)):
                break
            stats["permutation"] += 1
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("rotation cap")
            rot = [s.sample(32) for _ in range(4)]
            if any(rot):
                break
            stats["rotation"] += 1
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("matrix cap")
            mat = [s.byte() for _ in range(16)]
            if _invertible4(mat) and mat != [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]:
                break
            stats["matrix"] += 1
        order = [2, 3, 4]
        for i in range(2, 0, -1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        params = {2: perm, 3: rot, 4: mat}
        rounds.append([(5, [])] + [(1, sub)] + [(t, params[t]) for t in order])
    return rounds, tables, stats


def serialize(seed, rounds, version=2):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", version) + bytes([32]) + bytes(seed) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def serialize_manual(rounds):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", 0) + bytes([0]) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def forward(rounds, state, subkeys):
    s, k = list(state), 0
    for r in rounds:
        for t, p in r:
            if t == 1:
                s = [p[x] for x in s]
            elif t == 2:
                s = [s[p[i]] for i in range(16)]
            elif t == 3:
                for w in range(4):
                    v = int.from_bytes(bytes(s[4 * w:4 * w + 4]), "little")
                    n = p[w]
                    v = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF if n else v
                    s[4 * w:4 * w + 4] = list(v.to_bytes(4, "little"))
            elif t == 4:
                out = []
                for c in range(4):
                    col = s[4 * c:4 * c + 4]
                    for row in range(4):
                        acc = 0
                        for j in range(4):
                            acc ^= gmul(p[4 * row + j], col[j])
                        out.append(acc)
                s = out
            else:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k += 1
    return s


def vector(seed):
    rounds, _, stats = generate_v2(seed)
    data = serialize(seed, rounds)
    first = hmac.new(bytes(seed), LABEL_V2 + struct.pack(">I", 0) + b"\x01", hashlib.sha256).hexdigest()
    final = forward(rounds, list(range(16)), bytes(range(128)))
    return {"seed": bytes(seed).hex(), "first_block": first, "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "order": ["".join(str(t) for t, _ in r) for r in rounds],
            "final_state": bytes(final).hex(), "rejections": stats}


# ---------- exact analysis (integers only) ----------
def is_bijective(sb):
    return len(sb) == 256 and sorted(sb) == list(range(256))


def ddt_uniformity(sb):
    delta = 0
    for a in range(1, 256):
        c = Counter(sb[x ^ a] ^ sb[x] for x in range(256))
        delta = max(delta, max(c.values()))
    return delta


def ddt_full(sb):
    return [[Counter(sb[x ^ a] ^ sb[x] for x in range(256)).get(b, 0) for b in range(256)] for a in range(256)]


def _wht(f):
    f = list(f)
    h = 1
    while h < 256:
        for i in range(0, 256, h * 2):
            for j in range(i, i + h):
                x, y = f[j], f[j + h]
                f[j], f[j + h] = x + y, x - y
        h *= 2
    return f


def walsh_row(sb, b):
    """W[a,b] for all a, via the fast transform: W[.,b] = WHT of (-1)^(b . S(x))."""
    return _wht([1 - 2 * parity(b & sb[x]) for x in range(256)])


def walsh_naive(sb, a, b):
    return sum(1 - 2 * (parity(a & x) ^ parity(b & sb[x])) for x in range(256))


def max_abs_walsh(sb):
    return max(abs(w) for b in range(1, 256) for w in walsh_row(sb, b))


def nonlinearity(sb):
    return 128 - max_abs_walsh(sb) // 2


def lat_max_abs(sb):
    return max_abs_walsh(sb) // 2


def anf(truth):
    a = list(truth)
    h = 1
    while h < 256:
        for i in range(0, 256, h * 2):
            for j in range(i, i + h):
                a[j + h] ^= a[j]
        h *= 2
    return a


def algebraic_degree(sb):
    """Vectorial degree = max over non-zero component masks b of the degree of x -> b.S(x)."""
    deg = 0
    for b in range(1, 256):
        c = anf([parity(b & sb[x]) for x in range(256)])
        for m in range(255, -1, -1):
            if c[m]:
                deg = max(deg, bin(m).count("1"))
                break
    return deg


def fixed_points(sb):
    return sum(1 for x in range(256) if sb[x] == x)


def cycles(sb):
    seen, lens = [False] * 256, []
    for x in range(256):
        if not seen[x]:
            n, y = 0, x
            while not seen[y]:
                seen[y] = True
                y = sb[y]
                n += 1
            lens.append(n)
    return sorted(lens)


def metrics(sb):
    return {"bijective": is_bijective(sb), "delta": ddt_uniformity(sb), "nl": nonlinearity(sb),
            "degree": algebraic_degree(sb), "fixed_points": fixed_points(sb)}


def study_seed(i):
    return hashlib.sha256(b"DCL-M03-study-v1" + struct.pack(">I", i)).digest()


def holdout_seed(i):
    return hashlib.sha256(b"DCL-M04-holdout-v1" + struct.pack(">I", i)).digest()


def v1_tables(seed):
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import dcl_generator_v1_oracle as v1
    rounds, _ = v1.generate(seed)
    return [next(p for t, p in r if t == 1) for r in rounds]


def csv_study(seedfn, count):
    print("index,seed,fingerprint,descriptor_fingerprint_v0,order_signature,rej_matrix_a,rej_matrix_b,rej_permutation,rej_rotation,rej_matrix")
    for i in range(count):
        seed = seedfn(i)
        rounds, _, st = generate_v2(seed)
        sig = "-".join("".join(str(t) for t, _ in r) for r in rounds)
        print(",".join([str(i), seed.hex(), hashlib.sha256(serialize(seed, rounds)).hexdigest(),
                        hashlib.sha256(serialize_manual(rounds)).hexdigest(), sig,
                        str(st["matrix_a"]), str(st["matrix_b"]), str(st["permutation"]), str(st["rotation"]), str(st["matrix"])]))


def distributions():
    out = {}
    for name, gen in (("v1", lambda sd: v1_tables(sd)), ("v2", lambda sd: generate_v2(sd)[1])):
        dd, nl, dg, fp, distinct = Counter(), Counter(), Counter(), Counter(), set()
        both = 0
        for i in range(1000):
            for t in gen(study_seed(i)):
                m = metrics(t)
                dd[m["delta"]] += 1; nl[m["nl"]] += 1; dg[m["degree"]] += 1; fp[m["fixed_points"]] += 1
                distinct.add(bytes(t))
                both += (m["delta"] <= 4 and m["nl"] >= 112)
        out[name] = {"delta": dict(sorted(dd.items())), "nl": dict(sorted(nl.items())), "degree": dict(sorted(dg.items())),
                     "fixed_points": dict(sorted(fp.items())), "distinct_tables": len(distinct), "delta<=4_and_nl>=112": both}
    return out


def selftest():
    # FIPS 197 Figure 7 spot checks
    assert AES[0x00] == 0x63 and AES[0x01] == 0x7C and AES[0x53] == 0xED and AES[0xFF] == 0x16 and AES[0x10] == 0xCA, "AES S-box"
    assert sorted(AES) == list(range(256))
    assert ddt_uniformity(AES) == 4 and nonlinearity(AES) == 112 and algebraic_degree(AES) == 7
    ident = list(range(256))
    assert ddt_uniformity(ident) == 256 and nonlinearity(ident) == 0
    sw = list(range(256)); sw[0], sw[1] = 1, 0
    assert ddt_uniformity(sw) == 256 and nonlinearity(sw) == 0
    # fast Walsh row equals the naive definition on a sample
    for b in (1, 0x35, 0xFF):
        row = walsh_row(AES, b)
        assert all(row[a] == walsh_naive(AES, a, b) for a in range(256))
    # LAT = W/2 ; DDT rows sum to 256
    d = ddt_full(AES)
    assert all(sum(r) == 256 for r in d) and d[0][0] == 256
    # affine invariants on a few seeds
    for i in range(5):
        for t in generate_v2(study_seed(i))[1]:
            assert metrics(t) == {"bijective": True, "delta": 4, "nl": 112, "degree": 7, "fixed_points": fixed_points(t)}
    print("selftest ok")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]:
        selftest()
    elif a == ["--study"]:
        csv_study(study_seed, 1000)
    elif a == ["--holdout"]:
        csv_study(holdout_seed, 128)
    elif a == ["--analysis"]:
        print(json.dumps(distributions(), indent=1))
    elif a:
        print(json.dumps(vector(bytes.fromhex(a[0])), indent=1))
    else:
        print(json.dumps([vector(bytes(32)), vector(bytes(range(32))), vector(b"\xff" * 32)], indent=1))
