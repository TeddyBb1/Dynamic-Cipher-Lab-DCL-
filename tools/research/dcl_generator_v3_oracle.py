#!/usr/bin/env python3
"""Independent reference implementation of the DCL-128 profile generator, version 3 (standard library only).

Usage:
  python -I dcl_generator_v3_oracle.py              -> runs selftest() (reproduces the three frozen vectors), exit code 1 on mismatch
  python -I dcl_generator_v3_oracle.py --vectors    -> prints the three vectors as JSON

Written from GENERATOR_V3_SPECIFICATION.md only. Own GF(2^8), own HMAC stream, own AES S-box
(derived from its FIPS 197 definition), own affine S-box construction. It does not import any other oracle.
S_V3(x) = B(AES(A(x) ^ u)) ^ v ; binary matrices are 8 row masks, output bit i = parity(row[i] & input).
"""
import hashlib
import hmac
import struct
import sys

LABEL = b"DCL-128/v3/profile"
MAX_BLOCKS = 65536
MAX_SAMPLE_ATTEMPTS = 1024
MAX_CANDIDATES = 128


class GenerationError(Exception):
    pass


class Stream:
    def __init__(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must have 32 bytes")
        self.seed = bytes(seed)
        self.counter = 0
        self.buf = b""
        self.pos = 0
        self.consumed = 0  # raw bytes consumed so far

    def byte(self):
        if self.pos == len(self.buf):
            if self.counter >= MAX_BLOCKS:
                raise GenerationError("stream exhausted")
            self.buf = hmac.new(self.seed, LABEL + struct.pack(">I", self.counter) + b"\x01", hashlib.sha256).digest()
            self.counter += 1
            self.pos = 0
        b = self.buf[self.pos]
        self.pos += 1
        self.consumed += 1
        return b

    def sample(self, n):
        if not 1 <= n <= 256:
            raise ValueError("sample range")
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


# ---------------- GF(2^8), polynomial 0x11B ----------------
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


def gpow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r


def ginv(a):
    """Inverse_GF256(a) = a^254 (0 maps to 0, never used for Cauchy denominators)."""
    return gpow(a, 254)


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


def apply_binary(rows, x):
    return sum(parity(rows[i] & x) << i for i in range(8))


def affine_sbox(a, u, b, v):
    return [apply_binary(b, AES[apply_binary(a, x) ^ u]) ^ v for x in range(256)]


def draw_binary_matrix(s):
    for attempt in range(MAX_CANDIDATES):
        rows = [s.byte() for _ in range(8)]
        if rank8(rows) == 8:
            return rows
    raise GenerationError("binary matrix cap")


# ---------------- step D: Cauchy matrix ----------------
def cauchy_matrix_from_stream(s):
    """Draws the eight Sample values (Sample(256), Sample(255), ..., Sample(249)) and returns
    (16-byte row-major matrix, x list, y list)."""
    pool = list(range(256))
    for i in range(8):
        j = i + s.sample(256 - i)
        pool[i], pool[j] = pool[j], pool[i]
    x, y = pool[0:4], pool[4:8]
    m = [ginv(x[i] ^ y[j]) for i in range(4) for j in range(4)]
    return m, x, y


# ---------------- generator V3 ----------------
def generate_v3(seed):
    s = Stream(seed)
    rounds = []
    for _ in range(8):
        a = draw_binary_matrix(s)
        b = draw_binary_matrix(s)
        u = s.byte()
        v = s.byte()
        sub = affine_sbox(a, u, b, v)
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("permutation cap")
            perm = s.shuffled(16)
            if perm != list(range(16)):
                break
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("rotation cap")
            rot = [s.sample(32) for _ in range(4)]
            if any(rot):
                break
        mat, _, _ = cauchy_matrix_from_stream(s)
        order = [2, 3, 4]
        for i in range(2, 0, -1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        params = {2: perm, 3: rot, 4: mat}
        rounds.append([(5, [])] + [(1, sub)] + [(t, params[t]) for t in order])
    return rounds


def serialize(seed, rounds, version=3):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", version) + bytes([32]) + bytes(seed) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def order_signature(rounds):
    return "-".join("".join(str(t) for t, _ in r) for r in rounds)


def apply_stage(t, p, s):
    """One non-key stage of the cipher on a 16-byte list (types 1..4)."""
    if t == 1:
        return [p[x] for x in s]
    if t == 2:
        return [s[p[i]] for i in range(16)]
    if t == 3:
        s = list(s)
        for w in range(4):
            v = int.from_bytes(bytes(s[4 * w:4 * w + 4]), "little")
            n = p[w]
            v = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF if n else v
            s[4 * w:4 * w + 4] = list(v.to_bytes(4, "little"))
        return s
    if t == 4:
        out = []
        for c in range(4):
            col = s[4 * c:4 * c + 4]
            for row in range(4):
                acc = 0
                for j in range(4):
                    acc ^= gmul(p[4 * row + j], col[j])
                out.append(acc)
        return out
    raise ValueError("stage type")


def forward(rounds, state, subkeys):
    s, k = list(state), 0
    for r in rounds:
        for t, p in r:
            if t == 5:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k += 1
            else:
                s = apply_stage(t, p, s)
    return s


def first_block(seed):
    return hmac.new(bytes(seed), LABEL + struct.pack(">I", 0) + b"\x01", hashlib.sha256).hexdigest()


def vector(seed):
    rounds = generate_v3(seed)
    data = serialize(seed, rounds)
    first_mat = next(p for t, p in rounds[0] if t == 4)
    return {"seed": bytes(seed).hex(), "first_block": first_block(seed), "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "order": order_signature(rounds),
            "first_matrix": bytes(first_mat).hex(),
            "final_state": bytes(forward(rounds, list(range(16)), bytes(range(128)))).hex()}


FROZEN = {
    bytes(32): dict(first_block="859255c37aa966a2b4ede256c2590c3a5286af49e4776c4a0e8543f177f2b005",
                    sha256="181788eb3319b825bbd6824647b4b4e03d7e9b64ad0dbc5a77377b03f5e162cf",
                    order="51234-51324-51243-51432-51423-51432-51234-51234",
                    first_matrix="13890a409c308862b8790f3490c0bd9b", final_state="35ce2ffd174834e5e2b98a08d13a6629"),
    bytes(range(32)): dict(first_block="ee2b81c96be176a2d9e0305b985c30f5d09fb659d8c8399d53a5140086bc5e5a",
                           sha256="f7b64d67ecd0eaa720812314e39484adace8378be49b2d8ab6f351b54ac4691c",
                           order="51342-51432-51342-51324-51324-51342-51324-51342",
                           first_matrix="5d93d5f93e94210a73cb1f4646102f73", final_state="d4dc2d1a9e1f80e5af21550edc38d3a0"),
    b"\xff" * 32: dict(first_block="0a9a45c979340081a72d79c5f002a2e76c916f648d7853e63fdf00a7b7623319",
                       sha256="c4905292b1bcea65e937dfac2835ba105f06338bc5bbbbef35a84aad75f0eaea",
                       order="51423-51234-51342-51324-51243-51342-51324-51432",
                       first_matrix="bd4e84321639abe9aa69f2777bca30c1", final_state="8af72e84b87f4b0fa551b7d9aaf3f267"),
}


def study_seed(i):
    return hashlib.sha256(b"DCL-M03-study-v1" + struct.pack(">I", i)).digest()


def holdout_m04_seed(i):
    return hashlib.sha256(b"DCL-M04-holdout-v1" + struct.pack(">I", i)).digest()


def holdout_m05_seed(i):
    return hashlib.sha256(b"DCL-M05-holdout-v1" + struct.pack(">I", i)).digest()


def selftest():
    # AES S-box spot checks (FIPS 197)
    assert AES[0x00] == 0x63 and AES[0x01] == 0x7C and AES[0x53] == 0xED and AES[0xFF] == 0x16 and AES[0x10] == 0xCA
    assert sorted(AES) == list(range(256))
    assert gmul(0x57, 0x83) == 0xC1 and ginv(1) == 1 and all(gmul(a, ginv(a)) == 1 for a in range(1, 256))
    for seed, exp in FROZEN.items():
        got = vector(seed)
        assert got["length"] == 2505, "length"
        for k, v in exp.items():
            assert got[k] == v, f"vector mismatch {seed.hex()[:8]} {k}: {got[k]} != {v}"
    # step D properties on many seeds, plus an exact byte-consumption check
    zero_seen = 0
    for i in range(2000):
        s = Stream(study_seed(i))
        # skip to arbitrary positions by drawing some bytes
        for _ in range(i % 7):
            s.byte()
        start_pos = s.consumed
        m, x, y = cauchy_matrix_from_stream(s)
        used = s.consumed - start_pos
        # replay with eight Sample calls on a fresh stream at the same offset
        s2 = Stream(study_seed(i))
        for _ in range(i % 7):
            s2.byte()
        for k in range(8):
            s2.sample(256 - k)
        assert s2.consumed - start_pos == used, "step D byte consumption"
        assert len(set(x + y)) == 8, "parameters not distinct"
        assert all(v != 0 for v in m)
        zero_seen += (0 in x + y)
    assert zero_seen > 0, "zero never selected in 2000 draws (expected ~ 8/256 per draw)"
    # zero is permitted: forced pool where zero is selected
    class Fake(Stream):
        pass
    f = Stream(bytes(32))
    seq = iter([0, 0, 0, 0, 0, 0, 0, 0])  # Sample(n)=0 each time: identity pool -> x=[0,1,2,3], y=[4,5,6,7]
    f.byte = lambda: next(seq)
    m, x, y = cauchy_matrix_from_stream(f)
    assert x == [0, 1, 2, 3] and y == [4, 5, 6, 7] and m[0] == ginv(0 ^ 4)
    # full-profile counters
    for i in range(20):
        r = generate_v3(study_seed(i))
        assert len(serialize(study_seed(i), r)) == 2505
    print(f"selftest ok: 3 frozen vectors reproduced; Cauchy checks on 2000 draws (zero selected {zero_seen} times)")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--vectors"]:
        import json
        print(json.dumps([vector(k) for k in FROZEN], indent=1))
    else:
        try:
            selftest()
        except AssertionError as e:
            print("SELFTEST FAILED:", e)
            sys.exit(1)
