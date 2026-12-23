#!/usr/bin/env python3
"""Independent recomputation of the M09 small parameter set (M09_EXPERIMENTAL_PROTOCOL.md, section 7).

Uses the existing Python oracles for Generator V4 (dcl_generator_v4_oracle), key schedule v1 (dcl_keyschedule_oracle) and the
round function (dcl_generator_v3_oracle.forward), and its own AES-128. Shares no code with the C# experiment.

Usage: python -I m09_crosscheck.py <m09_small.csv written by the C# run>   -> prints "identical" or the differing rows, exit 0/1;
exit 2 if the file is not exactly the expected record set (m09_schema).
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_generator_v4_oracle as v4  # noqa: E402
import dcl_keyschedule_oracle as ks  # noqa: E402
import m09_schema  # noqa: E402

N_AV, BAL_BITS, SETS, PAIRS, COMM = 16, 8, 2, 32, 8
INSTANCES = [("v4", "study", 0, 0), ("v4", "study", 1, 0), ("v4", "holdout", 0, 1), ("aes", "aes", 0, 0),
             ("affine", "control", 0, 0), ("nomix", "control", 0, 0), ("slide", "control", 0, 0)]


def h(s):
    return hashlib.sha256(s.encode()).digest()


class Stream:
    def __init__(self, label):
        self.label, self.buf, self.ctr = label.encode(), b"", 0

    def take(self, n):
        while len(self.buf) < n:
            self.buf += hashlib.sha256(self.label + self.ctr.to_bytes(4, "big")).digest()
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


# ---- AES-128 (FIPS-197), written for this script ----
def _xt(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _gm(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = _xt(a), b >> 1
    return r


def _sbox():
    out = []
    for x in range(256):
        inv = 0 if x == 0 else pow_inv(x)
        y = inv
        for k in range(1, 5):
            y ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
        out.append(y ^ 0x63)
    return out


def pow_inv(x):
    r = 1
    for _ in range(254):  # x^254 = x^-1 in GF(2^8)
        r = _gm(r, x)
    return r


SB = _sbox()


def aes_round_keys(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rc = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SB[t[1]] ^ rc, SB[t[2]], SB[t[3]], SB[t[0]]]
            rc = _xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def aes_round(rk, r, s):
    if r == 0:
        s = [a ^ b for a, b in zip(s, rk[0])]
    s = [SB[a] for a in s]
    s = [s[(row + 4 * ((c + row) % 4))] for c in range(4) for row in range(4)]  # index = row + 4c
    if r < 9:
        m = []
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            m += [_gm(a[0], 2) ^ _gm(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _gm(a[1], 2) ^ _gm(a[2], 3) ^ a[3],
                  a[0] ^ a[1] ^ _gm(a[2], 2) ^ _gm(a[3], 3), _gm(a[0], 3) ^ a[1] ^ a[2] ^ _gm(a[3], 2)]
        s = m
    return [a ^ b for a, b in zip(s, rk[r + 1])]


def aes_encrypt(key, block):
    rk, s = aes_round_keys(key), list(block)
    for r in range(10):
        s = aes_round(rk, r, s)
    return bytes(s)


assert aes_encrypt(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


# ---- configurations ----
def config(cls, dataset, i, k, stream):
    """Returns (number of rounds, round function round(r, state) -> state)."""
    if cls == "aes":
        rk = aes_round_keys(stream.take(16))
        return 10, lambda r, s: aes_round(rk, r, s)
    rounds = v4.generate_v4(h(f"DCL-M09/seed/{dataset}/{i}"))
    kt = ks.derive_transform_key(stream.take(32), h("DCL-M09/salt"))
    keys = ks.derive_round_keys(kt, 8)
    if cls == "affine":
        rounds = [[(t, [x ^ 0x63 for x in range(256)] if t == 1 else p) for t, p in r] for r in rounds]
    elif cls == "nomix":
        rounds = [[(t, p) for t, p in r if t != 4] for r in rounds]
    elif cls == "slide":
        rounds, keys = [rounds[0]] * 8, [keys[0]] * 8
    return 8, lambda r, s: v3.forward([rounds[r]], s, keys[r])


def all_rounds(n, f, x):
    s, out = list(x), []
    for r in range(n):
        s = f(r, s)
        out.append(s)
    return out


def bit(block, b):
    return (block[b >> 3] >> (b & 7)) & 1


def measure(cls, dataset, i, k):
    st = Stream(f"DCL-M09/{cls}/{dataset}/{i}/{k}")
    n, f = config(cls, dataset, i, k, st)
    cells = [[[0] * 128 for _ in range(128)] for _ in range(n)]
    wsq = [0] * n
    for _ in range(N_AV):
        x = list(st.take(16))
        base = all_rounds(n, f, x)
        for ib in range(128):
            y = list(x)
            y[ib >> 3] ^= 1 << (ib & 7)
            fl = all_rounds(n, f, y)
            for r in range(n):
                d = [a ^ b for a, b in zip(base[r], fl[r])]
                wsq[r] += sum(bin(v).count("1") for v in d) ** 2
                for j in range(128):
                    cells[r][ib][j] += bit(d, j)
    rows = []
    for r in range(n):
        flat = [v for line in cells[r] for v in line]
        rows.append(dict(m1_sum=sum(flat), m1_sumsq=sum(v * v for v in flat), m1_wsumsq=wsq[r], m1_min=min(flat), m1_max=max(flat),
                         m1_maxdev=max(abs(2 * v - N_AV) for v in flat), m1_zero=flat.count(0)))
    m = 1 << BAL_BITS
    b = st.take(16)
    ones = [[0] * 128 for _ in range(n)]
    for j in range(m):
        x = list(b)
        x[0] ^= j & 0xFF
        x[1] ^= j >> 8
        out = all_rounds(n, f, x)
        for r in range(n):
            for q in range(128):
                ones[r][q] += bit(out[r], q)
    for r in range(n):
        rows[r].update(m3_m=m, m3_maxdev=max(abs(2 * v - m) for v in ones[r]), m3_const=sum(1 for v in ones[r] if v in (0, m)))
    zeros = [0] * n
    for s_ in range(SETS):
        base = st.take(16)
        acc = [[0] * 16 for _ in range(n)]
        for v in range(256):
            x = list(base)
            x[s_ % 16] = v
            out = all_rounds(n, f, x)
            for r in range(n):
                acc[r] = [a ^ c for a, c in zip(acc[r], out[r])]
        for r in range(n):
            zeros[r] += acc[r].count(0)
    f0 = all_rounds(n, f, [0] * 16)
    hold = [0] * n
    for _ in range(PAIRS):
        x, y = list(st.take(16)), list(st.take(16))
        fx, fy, fxy = all_rounds(n, f, x), all_rounds(n, f, y), all_rounds(n, f, [a ^ c for a, c in zip(x, y)])
        for r in range(n):
            hold[r] += all((a ^ c ^ d ^ e) == 0 for a, c, d, e in zip(fx[r], fy[r], fxy[r], f0[r]))
    comm = -1
    if cls != "aes":
        comm = 0
        for _ in range(COMM):
            x = list(st.take(16))
            a = all_rounds(n, f, f(0, x))[-1]
            c = f(0, all_rounds(n, f, x)[-1])
            comm += a == c
    for r in range(n):
        rows[r].update(m4_sets=SETS, m4_zero=zeros[r], m5_pairs=PAIRS, m5_hold=hold[r],
                       m6_n=COMM if (comm >= 0 and r == n - 1) else 0, m6_hold=comm if r == n - 1 else -1)
        rows[r].update({"class": cls, "dataset": dataset, "index": i, "key": k, "round": r + 1, "n_av": N_AV})
    return rows


def main():
    expected = set().union(*(m09_schema.instance_rows(*inst) for inst in INSTANCES))
    try:  # D-12: duplicates, missing or extra records and a wrong header are rejected before any comparison
        rows = m09_schema.read_rows(sys.argv[1], expected, n_av=N_AV, as_int=False)
    except m09_schema.SchemaError as ex:
        print("REJECTED:", ex)
        return 2
    theirs = {(r["class"], r["dataset"], r["index"], r["key"], r["round"]): r for r in rows}
    bad = 0
    for inst in INSTANCES:
        for row in measure(*inst):
            key = tuple(str(row[c]) for c in ("class", "dataset", "index", "key", "round"))
            other = theirs.pop(key, None)
            diff = [c for c in row if other is None or str(row[c]) != other[c]]
            if diff:
                bad += 1
                print("DIFFER", key, diff)
    if theirs:
        bad += len(theirs)
        print("ROWS ONLY IN C#:", sorted(theirs))
    print("identical" if not bad else f"{bad} rows differ")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
