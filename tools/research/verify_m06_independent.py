#!/usr/bin/env python3
"""Independent verification of the V4 mathematics and vectors (M06). Standard library only.

Usage: python -I verify_m06_independent.py [--quick]      (exit code 1 if any check fails)

Deliberately imports NOTHING from the other oracles: own GF(2^w) arithmetic, own HMAC stream, own V3/V4 generator,
own bit-level layer builder, own transposition, own exact support-rank search, own frozen-vector parser.
Parts:
  (a) toy analogues, brute force over all inputs: Theorem 2 (differential and linear), the trace-pairing relation,
      controls (non-MDS matrix), Proposition 4 (arbitrary rotations + column-complete P), counterexamples without it.
  (b) real 128x128 layers of >= 40 V4 profiles: exact B_diff and B_lin (support rank, cap 5) for every round; V3 control
      against docs/crypto/data/m06_layers.csv; Proposition 4 on 300 layers (both orders).
  (c) the three frozen vectors against the spec table (section 7) and the C# test GeneratorV4Tests.
  (d) headline numbers of the spec against m06_layers.csv / m06_comparison_summary.json and by recomputation.
"""
import csv
import hashlib
import hmac
import itertools
import json
import math
import os
import random
import re
import struct
import sys
import time
from multiprocessing import Pool

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)
    return cond


# =====================================================================================================
# generic GF(2^w)
# =====================================================================================================
class GF:
    def __init__(self, w, poly):
        self.w, self.poly, self.size = w, poly, 1 << w
        self.mul_t = [[self._mul(a, b) for b in range(self.size)] for a in range(self.size)]
        self.inv_t = [0] * self.size
        for a in range(1, self.size):
            self.inv_t[a] = next(b for b in range(1, self.size) if self.mul_t[a][b] == 1)
        # trace and the dual-basis map D(a)_k = Tr(a * e_k)
        self.tr = [0] * self.size
        for a in range(self.size):
            t, z = 0, a
            for _ in range(w):
                t ^= z
                z = self.mul_t[z][z]
            assert t in (0, 1)
            self.tr[a] = t

    def _mul(self, a, b):
        p = 0
        for _ in range(self.w):
            if b & 1:
                p ^= a
            a <<= 1
            if a >> self.w:
                a ^= self.poly
            b >>= 1
        return p

    def det(self, m):  # Laplace, characteristic 2
        n = len(m)
        if n == 1:
            return m[0][0]
        d = 0
        for j in range(n):
            if m[0][j]:
                d ^= self.mul_t[m[0][j]][self.det([[r[k] for k in range(n) if k != j] for r in m[1:]])]
        return d

    def is_mds(self, M, c):  # all square submatrices non-singular
        for k in range(1, c + 1):
            for R in itertools.combinations(range(c), k):
                for Q in itertools.combinations(range(c), k):
                    if self.det([[M[r][q] for q in Q] for r in R]) == 0:
                        return False
        return True

    def invertible(self, M):
        return self.det(M) != 0


GF256 = GF(8, 0x11B)


# =====================================================================================================
# state as an integer: byte i occupies bits [w*i, w*i+w)
# =====================================================================================================
def to_bytes_list(s, n, w):
    m = (1 << w) - 1
    return [(s >> (w * i)) & m for i in range(n)]


def from_bytes_list(b, w):
    s = 0
    for i, v in enumerate(b):
        s |= v << (w * i)
    return s


def stage_perm(p, n, w):
    def f(s):
        b = to_bytes_list(s, n, w)
        return from_bytes_list([b[p[i]] for i in range(n)], w)  # out[i] = in[p[i]]
    return f


def stage_rot(rots, c, ncols, w):
    W = c * w
    mask = (1 << W) - 1

    def f(s):
        out = 0
        for k in range(ncols):
            v = (s >> (W * k)) & mask  # little-endian: byte 0 of the word is least significant
            r = rots[k] % W
            if r:
                v = ((v << r) | (v >> (W - r))) & mask
            out |= v << (W * k)
        return out
    return f


def stage_mix(M, c, ncols, gf):
    w = gf.w
    n = c * ncols

    def f(s):
        b = to_bytes_list(s, n, w)
        o = []
        for col in range(ncols):
            x = b[c * col:c * col + c]
            for r in range(c):
                a = 0
                for j in range(c):
                    a ^= gf.mul_t[M[r][j]][x[j]]
                o.append(a)
        return from_bytes_list(o, w)
    return f


def layer_cols(stages, nbits):
    cols = []
    for p in range(nbits):
        s = 1 << p
        for st in stages:
            s = st(s)
        cols.append(s)
    return cols


def transpose_cols(cols, nbits):
    """cols[p] bit i = L[i][p]. Returns columns of L^T: out[i] bit p = L[i][p]."""
    out = [0] * nbits
    for p, c in enumerate(cols):
        for i in range(nbits):
            if (c >> i) & 1:
                out[i] |= 1 << p
    return out


def wt_int(v, n, w):
    m = (1 << w) - 1
    return sum(1 for i in range(n) if (v >> (w * i)) & m)


_WT = {}


def _wtab(n, w):
    if (n, w) not in _WT:
        _WT[(n, w)] = [wt_int(v, n, w) for v in range(1 << (n * w))]
    return _WT[(n, w)]


def brute_branch(cols, n, w):
    """min over non-zero x of wt(x)+wt(Lx): exhaustive Gray-code enumeration, all 2^(n*w) inputs."""
    N = n * w
    wtab = _wtab(n, w)
    best = 10 ** 9
    x = v = 0
    for i in range(1, 1 << N):
        bit = (i & -i).bit_length() - 1
        x ^= 1 << bit
        v ^= cols[bit]
        s = wtab[x] + wtab[v]
        if s < best:
            best = s
    return best


def is_perm_invertible(cols, N):
    basis = []
    for v in cols:
        for b in basis:
            v = min(v, v ^ b)
        if not v:
            return False
        basis.append(v)
    return True


# =====================================================================================================
# (a) toy analogues
# =====================================================================================================
def rand_mds(rng, gf, c, want_mds=True, tries=100000):
    for _ in range(tries):
        M = [[rng.randrange(gf.size) for _ in range(c)] for _ in range(c)]
        if gf.invertible(M) and gf.is_mds(M, c) == want_mds:
            return M
    raise RuntimeError("no matrix found")


def col_complete_toy(rng, c):
    while True:
        p = list(range(c * c))
        rng.shuffle(p)
        N = [[0] * c for _ in range(c)]
        for o in range(c * c):
            N[p[o] // c][o // c] += 1
        if all(v == 1 for row in N for v in row):
            return p


def toy_theorem2(rng, cfgs, trials):
    print("(a1) toy Theorem 2: Q(I (x) M)P' with byte permutations and byte-aligned rotations, brute force")
    total = ok = 0
    for (w, poly, c, ncols) in cfgs:
        gf = GF(w, poly)
        n, N = c * ncols, c * ncols * w
        for t in range(trials):
            M = rand_mds(rng, gf, c)
            pa = list(range(n)); rng.shuffle(pa)
            pb = list(range(n)); rng.shuffle(pb)
            rots = [w * rng.randrange(c) for _ in range(ncols)]
            stg = {"P": stage_perm(pa, n, w), "Q": stage_perm(pb, n, w), "R": stage_rot(rots, c, ncols, w),
                   "M": stage_mix(M, c, ncols, gf)}
            order = rng.choice(["PRM", "PMR", "RPM", "RMP", "MPR", "MRP", "PQM", "MPQ", "PMQ"])
            # P, Q, R: P and Q are two independent byte permutations; names in the order string are stage names
            stages = [stg[ch] for ch in order]
            cols = layer_cols(stages, N)
            colsT = transpose_cols(cols, N)
            bd, bl = brute_branch(cols, n, w), brute_branch(colsT, n, w)
            total += 1
            if bd == bl == c + 1:
                ok += 1
            else:
                check(False, f"toy theorem 2 w={w} c={c} order={order} B_diff={bd} B_lin={bl} expected {c+1}")
        print(f"   GF(2^{w}) column {c}, {ncols} columns ({N} bits): {trials} cases done")
    print(f"   {ok}/{total} layers: B_diff = B_lin = c+1")
    return total, ok


def toy_controls(rng, cfgs, trials):
    print("(a2) toy controls: non-MDS M gives B_diff(L) = B_diff(M), B_lin(L) = B_diff(M^T) (field transpose)")
    done = 0
    for (w, poly, c, ncols) in cfgs:
        gf = GF(w, poly)
        n, N = c * ncols, c * ncols * w
        for _ in range(trials):
            M = rand_mds(rng, gf, c, want_mds=False)
            pa = list(range(n)); rng.shuffle(pa)
            rots = [w * rng.randrange(c) for _ in range(ncols)]
            stages = [stage_perm(pa, n, w), stage_rot(rots, c, ncols, w), stage_mix(M, c, ncols, gf)]
            cols = layer_cols(stages, N)
            bd, bl = brute_branch(cols, n, w), brute_branch(transpose_cols(cols, N), n, w)
            # one column alone
            cc = layer_cols([stage_mix(M, c, 1, gf)], c * w)
            MT = [[M[j][i] for j in range(c)] for i in range(c)]
            ccT = layer_cols([stage_mix(MT, c, 1, gf)], c * w)
            check(bd == brute_branch(cc, c, w), f"control diff w={w} c={c}")
            check(bl == brute_branch(ccT, c, w), f"control lin (trace pairing) w={w} c={c}: {bl} vs {brute_branch(ccT, c, w)}")
            check(bd < c + 1 or bl < c + 1 or False, "non-MDS has B<c+1 in some direction")
            done += 1
    print(f"   {done} non-MDS cases: B_diff(L)=B_diff(M) and B_lin(L)=B_diff(M^T) in every case")
    return done


def toy_trace_pairing(cfgs):
    print("(a3) trace pairing: T_a^T = D T_a D^-1 for all a, D(a)_k = Tr(a e_k) symmetric and invertible")
    for (w, poly, c, ncols) in cfgs[:1] + [(8, 0x11B, 4, 4)]:
        gf = GF(w, poly)
        D = [[gf.tr[gf.mul_t[1 << j][1 << k]] for j in range(w)] for k in range(w)]  # D[k][j] = Tr(e_j e_k)
        check(all(D[k][j] == D[j][k] for k in range(w) for j in range(w)), "D symmetric")

        def matmul(A, B):
            return [[sum(A[i][k] & B[k][j] for k in range(w)) & 1 for j in range(w)] for i in range(w)]

        def T(a):  # 8x8 matrix of x -> a*x : column j = a*e_j
            return [[(gf.mul_t[a][1 << j] >> i) & 1 for j in range(w)] for i in range(w)]

        def tr_(A):
            return [[A[j][i] for j in range(w)] for i in range(w)]
        # D invertible: columns independent
        cols = [sum(D[i][j] << i for i in range(w)) for j in range(w)]
        check(is_perm_invertible(cols, w), "D invertible")
        bad = 0
        for a in range(gf.size):
            lhs = matmul(tr_(T(a)), D)
            rhs = matmul(D, T(a))  # T_a^T D = D T_a
            if lhs != rhs:
                bad += 1
        check(bad == 0, f"T_a^T D = D T_a failed for {bad} elements in GF(2^{w})")
        print(f"   GF(2^{w}): relation holds for all {gf.size} elements")


def toy_prop4(rng, trials):
    print("(a4) toy Proposition 4: column-complete P, arbitrary bit rotations, B >= c+1 in both directions; controls")
    cfgs = [(4, 0x13, 2), (3, 0xB, 2), (2, 0x7, 2), (2, 0x7, 3)]
    res = {}
    for (w, poly, c) in cfgs:
        gf = GF(w, poly)
        ncols = c
        n, N = c * ncols, c * ncols * w
        cc_min = 99
        viol = {"RPM": 0, "MPR": 0}
        other = {}
        nontriv_rot = 0
        for _ in range(trials):
            M = rand_mds(rng, gf, c)
            P = col_complete_toy(rng, c)
            rots = [rng.randrange(c * w) for _ in range(ncols)]
            if any(r % w for r in rots):
                nontriv_rot += 1
            sp, sr, sm = stage_perm(P, n, w), stage_rot(rots, c, ncols, w), stage_mix(M, c, ncols, gf)
            for order, stages in (("RPM", [sr, sp, sm]), ("MPR", [sm, sp, sr])):
                cols = layer_cols(stages, N)
                bd, bl = brute_branch(cols, n, w), brute_branch(transpose_cols(cols, N), n, w)
                cc_min = min(cc_min, bd, bl)
                if min(bd, bl) < c + 1:
                    viol[order] += 1
            # other orders (not claimed): how often does B drop below c+1 ?
            for order in ("PRM", "RMP", "PMR", "MRP"):
                st = {"P": sp, "R": sr, "M": sm}
                cols = layer_cols([st[ch] for ch in order], N)
                bd, bl = brute_branch(cols, n, w), brute_branch(transpose_cols(cols, N), n, w)
                other.setdefault(order, [0, 0])
                other[order][0] += 1
                if min(bd, bl) < c + 1:
                    other[order][1] += 1
        # control: P NOT column-complete
        ctrl_bad = 0
        for _ in range(trials):
            M = rand_mds(rng, gf, c)
            while True:
                P = list(range(n)); rng.shuffle(P)
                Nn = [[0] * c for _ in range(c)]
                for o in range(n):
                    Nn[P[o] // c][o // c] += 1
                if not all(v == 1 for row in Nn for v in row):
                    break
            rots = [rng.randrange(c * w) for _ in range(ncols)]
            cols = layer_cols([stage_rot(rots, c, ncols, w), stage_perm(P, n, w), stage_mix(M, c, ncols, gf)], N)
            if min(brute_branch(cols, n, w), brute_branch(transpose_cols(cols, N), n, w)) < c + 1:
                ctrl_bad += 1
        res[(w, c)] = dict(trials=trials, min_B=cc_min, viol_RPM=viol["RPM"], viol_MPR=viol["MPR"],
                           non_byte_aligned=nontriv_rot, other_orders=other, control_not_column_complete_below=ctrl_bad)
        check(viol["RPM"] == 0 and viol["MPR"] == 0, f"Prop 4 violated in toy w={w} c={c}")
        print(f"   w={w} c={c}: {trials} cases x 2 orders x 2 directions, min B = {cc_min} (claim >= {c+1}); "
              f"orders not claimed (below c+1 / total): {other}; control without column-completeness below c+1: {ctrl_bad}/{trials}")
    return res


def count_column_complete():
    print("(a5) number of column-complete permutations: brute force on 2x2 and 3x3 analogues vs (c!)^(2c)")
    out = {}
    for c in (2, 3):
        cnt = 0
        for p in itertools.permutations(range(c * c)):
            N = [[0] * c for _ in range(c)]
            for o in range(c * c):
                N[p[o] // c][o // c] += 1
            if all(v == 1 for row in N for v in row):
                cnt += 1
        exp = math.factorial(c) ** (2 * c)
        check(cnt == exp, f"count c={c}: {cnt} != {exp}")
        out[c] = (cnt, exp)
        print(f"   c={c}: {cnt} column-complete permutations of {c*c}; formula {exp}")
    print(f"   c=4: formula 24^8 = {24**8:,} (spec: 110,075,314,176); log2 = {math.log2(24**8):.3f}; "
          f"16! = {math.factorial(16):,}, log2 = {math.log2(math.factorial(16)):.3f}")
    check(24 ** 8 == 110075314176, "24^8")
    return out


# =====================================================================================================
# own generator (V3 and V4 rules, written from the specifications)
# =====================================================================================================
class Stream:
    def __init__(self, seed, label):
        self.seed, self.label, self.ctr, self.buf, self.pos = bytes(seed), label, 0, b"", 0

    def byte(self):
        if self.pos == len(self.buf):
            assert self.ctr < 65536
            self.buf = hmac.new(self.seed, self.label + struct.pack(">I", self.ctr) + b"\x01", hashlib.sha256).digest()
            self.ctr += 1
            self.pos = 0
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def sample(self, n):
        lim = (256 // n) * n
        for _ in range(1024):
            x = self.byte()
            if x < lim:
                return x % n
        raise RuntimeError("sampling exhausted")


def _aes_sbox():
    inv = [0] + [next(b for b in range(1, 256) if GF256.mul_t[a][b] == 1) for a in range(1, 256)]

    def rotl(x, n):
        return ((x << n) | (x >> (8 - n))) & 255
    return [inv[x] ^ rotl(inv[x], 1) ^ rotl(inv[x], 2) ^ rotl(inv[x], 3) ^ rotl(inv[x], 4) ^ 0x63 for x in range(256)]


AES = _aes_sbox()


def _rank8(rows):
    basis = []
    for v in rows:
        for b in basis:
            v = min(v, v ^ b)
        if v:
            basis.append(v)
    return len(basis)


def _bin_apply(rows, x):
    return sum((bin(rows[i] & x).count("1") & 1) << i for i in range(8))


def draw_invertible(s):
    for _ in range(128):
        rows = [s.byte() for _ in range(8)]
        if _rank8(rows) == 8:
            return rows
    raise RuntimeError("cap")


def column_complete(s):
    sigma = []
    for _ in range(4):
        sg = [0, 1, 2, 3]
        for i in range(3):
            j = i + s.sample(4 - i)
            sg[i], sg[j] = sg[j], sg[i]
        sigma.append(sg)
    p = [None] * 16
    for o in range(4):
        src = [0, 1, 2, 3]
        for i in range(3):
            j = i + s.sample(4 - i)
            src[i], src[j] = src[j], src[i]
        for slot in range(4):
            c = src[slot]
            p[4 * o + slot] = 4 * c + sigma[c].index(o)
    return p


def generate(seed, version=4, rot_mode=None, order_force=None):
    """version 4: column-complete P, byte-aligned rotations. version 3: random permutation, Sample(32) rotations.
    rot_mode='any' with version 4: column-complete P but Sample(32) rotations (Proposition 4 layers);
    order_force: list like [3, 2, 4] replaces the E-step result (the two E draws are still consumed)."""
    s = Stream(seed, b"DCL-128/v%d/profile" % version)
    rounds = []
    for _ in range(8):
        A, B = draw_invertible(s), draw_invertible(s)
        u, v = s.byte(), s.byte()
        sbox = [_bin_apply(B, AES[_bin_apply(A, x) ^ u]) ^ v for x in range(256)]
        if version == 4:
            perm = column_complete(s)
        else:
            for _a in range(128):
                perm = list(range(16))
                for i in range(15, 0, -1):
                    j = s.sample(i + 1)
                    perm[i], perm[j] = perm[j], perm[i]
                if perm != list(range(16)):
                    break
        for _a in range(128):
            if version == 4 and rot_mode is None:
                rot = [8 * s.sample(4) for _ in range(4)]
            else:
                rot = [s.sample(32) for _ in range(4)]
            if any(rot):
                break
        pool = list(range(256))
        for i in range(8):
            j = i + s.sample(256 - i)
            pool[i], pool[j] = pool[j], pool[i]
        xs, ys = pool[:4], pool[4:8]
        mat = [GF256.inv_t[xs[i] ^ ys[j]] for i in range(4) for j in range(4)]
        order = [2, 3, 4]
        for i in (2, 1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        if order_force is not None:
            order = list(order_force)
        params = {2: perm, 3: rot, 4: mat}
        rounds.append([(5, [])] + [(1, sbox)] + [(t, params[t]) for t in order])
    return rounds


def serialize(seed, rounds, version):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", version) + bytes([32]) + bytes(seed) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def forward(rounds, state, subkeys):
    s, k = list(state), 0
    for r in rounds:
        for t, p in r:
            if t == 5:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k += 1
            elif t == 1:
                s = [p[x] for x in s]
            elif t == 2:
                s = [s[p[i]] for i in range(16)]
            elif t == 3:
                for w_ in range(4):
                    v = int.from_bytes(bytes(s[4 * w_:4 * w_ + 4]), "little")
                    n = p[w_] % 32
                    v = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
                    s[4 * w_:4 * w_ + 4] = list(v.to_bytes(4, "little"))
            else:
                o = []
                for c in range(4):
                    x = s[4 * c:4 * c + 4]
                    for r_ in range(4):
                        a = 0
                        for j in range(4):
                            a ^= GF256.mul_t[p[4 * r_ + j]][x[j]]
                        o.append(a)
                s = o
    return s


# ---------------------------------------------------------------- real 128-bit layer
def round_layer_cols(rd):
    stages = []
    for t, p in rd:
        if t == 2:
            stages.append(stage_perm(p, 16, 8))
        elif t == 3:
            stages.append(stage_rot(p, 4, 4, 8))
        elif t == 4:
            stages.append(stage_mix([p[4 * r:4 * r + 4] for r in range(4)], 4, 4, GF256))
    return layer_cols(stages, 128)


_JM = [255 << (8 * j) for j in range(16)]
_FULL = (1 << 128) - 1
_COMB = {k: list(itertools.combinations(range(16), k)) for k in range(1, 5)}


def exact_branch(cols, T=5):
    """Exact B up to cap T by the support-rank criterion over GF(2) with byte blocks:
    a non-zero x with supp(x) in byte set I and supp(Lx) in byte set J exists iff the 8|I| images L(e_p), p in bits(I),
    restricted to the output bits outside J (rows J^c), are linearly dependent over GF(2).
    Returns B if B<=T else T+1."""
    for total in range(2, T + 1):
        for a in range(1, total):
            b = total - a
            if a > 16 or b > 16:
                continue
            Is = _COMB.get(a) or list(itertools.combinations(range(16), a))
            Js = _COMB.get(b) or list(itertools.combinations(range(16), b))
            jmasks = []
            for J in Js:
                m = _FULL
                for j in J:
                    m &= ~_JM[j]  # keep only the output bits OUTSIDE J: those rows must vanish
                jmasks.append(m)
            for I in Is:
                base = [cols[8 * i + k] for i in I for k in range(8)]
                for m in jmasks:
                    basis = []
                    dep = False
                    for v in base:
                        v &= m
                        for bb in basis:
                            v = min(v, v ^ bb)
                        if not v:
                            dep = True
                            break
                        basis.append(v)
                    if dep:
                        return total
    return T + 1


def layer_job(args):
    """args = (cols,) -> (B_diff, B_lin) of the layer by exact search, cap 5."""
    cols = args
    colsT = transpose_cols(cols, 128)
    return exact_branch(cols), exact_branch(colsT)


def layer_invertible(cols):
    return is_perm_invertible(cols, 128)


def single_byte_witness(cols):
    """min over single non-zero input bytes of 1 + wt(Lx): an explicit upper bound on B."""
    best = 99
    for i in range(16):
        for val in range(1, 256):
            v = 0
            for k in range(8):
                if (val >> k) & 1:
                    v ^= cols[8 * i + k]
            best = min(best, 1 + wt_int(v, 16, 8))
    return best


def seeds_own(n):
    return [hashlib.sha256(b"M06-independent-verification-seed-" + struct.pack(">I", i)).digest() for i in range(n)]


def study_seed(i):  # formula of the study set, re-derived from docs (sha256("DCL-M03-study-v1" || u32be(i)))
    return hashlib.sha256(b"DCL-M03-study-v1" + struct.pack(">I", i)).digest()


# =====================================================================================================
# (b) real layers
# =====================================================================================================
def real_v4_layers(pool, nown, nstudy):
    print(f"(b1) real V4 layers: own generator, {nown} own seeds + {nstudy} study seeds + 3 frozen seeds, exact cap-5 search")
    seeds = seeds_own(nown) + [study_seed(i) for i in range(nstudy)] + [bytes(32), bytes(range(32)), b"\xff" * 32]
    tasks, meta = [], []
    for sd in seeds:
        rounds = generate(sd, 4)
        for r, rd in enumerate(rounds):
            cols = round_layer_cols(rd)
            check(layer_invertible(cols), f"layer not invertible seed={sd.hex()[:8]} r={r}")
            mat = next(p for t, p in rd if t == 4)
            perm = next(p for t, p in rd if t == 2)
            rot = next(p for t, p in rd if t == 3)
            check(all(x in (0, 8, 16, 24) for x in rot) and any(rot), "rotation vector not byte aligned/non-zero")
            check(sorted(perm) == list(range(16)), "perm not a permutation")
            Nn = [[0] * 4 for _ in range(4)]
            for o in range(16):
                Nn[perm[o] // 4][o // 4] += 1
            check(all(v == 1 for row in Nn for v in row), "perm not column complete")
            M4 = [mat[4 * i:4 * i + 4] for i in range(4)]
            MT = [[M4[j][i] for j in range(4)] for i in range(4)]
            check(GF256.is_mds(M4, 4) and GF256.is_mds(MT, 4), "M or M^T not MDS (69 minors)")
            tasks.append(cols)
            meta.append((sd.hex()[:8], r))
    t0 = time.time()
    res = pool.map(layer_job, tasks, chunksize=2)
    cnt = {}
    for (sd, r), (bd, bl) in zip(meta, res):
        cnt[(bd, bl)] = cnt.get((bd, bl), 0) + 1
        check(bd == 5 and bl == 5, f"V4 layer seed={sd} round={r} B_diff={bd} B_lin={bl}")
    for cols in tasks[:24]:
        check(single_byte_witness(cols) == 5, "single-byte witness weight != 5")
    print(f"   {len(seeds)} profiles, {len(tasks)} layers x 2 directions; (B_diff, B_lin) counts {cnt}; {time.time()-t0:.0f}s")
    return len(seeds), len(tasks), cnt


def gtrace_check_real(n=6):
    """Relation L_M^T D4 = D4 L_{M^T} on the real 32x32 binary column maps (and that D4 preserves byte weight)."""
    # D(a): bit k = Tr(a e_k)
    def Dfun(a):
        return sum(GF256.tr[GF256.mul_t[a][1 << k]] << k for k in range(8))
    ok = 0
    for sd in seeds_own(n):
        rd = generate(sd, 4)[0]
        mat = next(p for t, p in rd if t == 4)
        M4 = [mat[4 * i:4 * i + 4] for i in range(4)]
        MT = [[M4[j][i] for j in range(4)] for i in range(4)]
        LM = layer_cols([stage_mix(M4, 4, 1, GF256)], 32)
        LMT = layer_cols([stage_mix(MT, 4, 1, GF256)], 32)
        LMt = transpose_cols(LM, 32)  # binary transpose

        def D4(v):
            return sum(Dfun((v >> (8 * i)) & 255) << (8 * i) for i in range(4))
        # L_M^T (D4 x) == D4 (L_{M^T} x) for all basis x (linear maps => enough)
        def apply(cols, x):
            v, p = 0, 0
            while x:
                if x & 1:
                    v ^= cols[p]
                x >>= 1
                p += 1
            return v
        for p in range(32):
            x = 1 << p
            lhs = apply(LMt, D4(x))
            rhs = D4(apply(LMT, x))
            check(lhs == rhs, "L_M^T D4 != D4 L_{M^T}")
        ok += 1
    print(f"(b2) trace-pairing relation L_M^T D4 = D4 L_(M^T) verified on {ok} real V4 matrices (all 32 basis vectors)")


def v3_control(pool, csvrows, nseeds):
    print(f"(b3) V3 control: recompute exact (B_diff, B_lin) of {nseeds}x8 V3 study layers and compare with m06_layers.csv")
    tasks, keys = [], []
    for i in range(nseeds):
        rounds = generate(study_seed(i), 3)
        for r, rd in enumerate(rounds):
            tasks.append(round_layer_cols(rd))
            keys.append(("3", "study", str(i), str(r)))
    res = pool.map(layer_job, tasks, chunksize=4)
    mism = 0
    for k, (bd, bl) in zip(keys, res):
        row = csvrows.get(k)
        if row is None or (int(row["layer_b_diff"]), int(row["layer_b_lin"])) != (min(bd, 5), min(bl, 5)):
            mism += 1
            print("   mismatch", k, (bd, bl), None if row is None else (row["layer_b_diff"], row["layer_b_lin"]))
    check(mism == 0, f"V3 control mismatches: {mism}")
    c = {}
    for bd, bl in res:
        c[(bd, bl)] = c.get((bd, bl), 0) + 1
    print(f"   {len(tasks)} layers, {mism} mismatches against the csv; distribution {sorted(c.items())}")
    return len(tasks), mism


def prop4_real(pool, n):
    print(f"(b4) Proposition 4 on real layers: column-complete P, Sample(32) rotations, {n} layers per order, exact cap 5")
    tasks, nonaligned = [], 0
    out = {}
    for name, force in (("R,P,M", [3, 2, 4]), ("M,P,R", [4, 2, 3])):
        tasks = []
        k = 0
        i = 0
        while len(tasks) < n:
            rounds = generate(hashlib.sha256(b"prop4-" + struct.pack(">I", i)).digest(), 4, rot_mode="any", order_force=force)
            i += 1
            for rd in rounds:
                if len(tasks) < n:
                    rot = next(p for t, p in rd if t == 3)
                    nonaligned += any(x % 8 for x in rot)
                    tasks.append(round_layer_cols(rd))
        res = pool.map(layer_job, tasks, chunksize=4)
        c = {}
        for bd, bl in res:
            c[(bd, bl)] = c.get((bd, bl), 0) + 1
        bad = sum(v for k_, v in c.items() if k_ != (5, 5))
        check(bad == 0, f"Prop 4 order {name}: {bad} layers with B<5 ({c})")
        out[name] = c
        print(f"   order {name}: {len(tasks)} layers, (B_diff,B_lin) counts {sorted(c.items())}")
    print(f"   layers with at least one non-byte-aligned rotation: {nonaligned}")
    return out


def rp_redundancy():
    print("(b5) '255 rotation vectors give the same layer for every product R P' (orders R,P,M and P,R,M)")
    rd = generate(seeds_own(1)[0], 4)[0]
    perm = next(p for t, p in rd if t == 2)
    mat = next(p for t, p in rd if t == 4)
    M4 = [mat[4 * i:4 * i + 4] for i in range(4)]
    rot = [8, 16, 0, 24]

    def rperm(r):  # byte permutation of a word-local rotation by r bits (multiple of 8): out[i] = in[(i - r/8) mod 4]
        return [4 * (i // 4) + (i % 4 - r[i // 4] // 8) % 4 for i in range(16)]

    def comp_RP(p, r):  # R first then P: out[i] = in[rp[p[i]]]
        rp = rperm(r)
        return [rp[p[i]] for i in range(16)]

    def comp_PR(p, r):  # P first then R: out[i] = in[p[rp[i]]]
        rp = rperm(r)
        return [p[rp[i]] for i in range(16)]
    base_RP, base_PR = comp_RP(perm, rot), comp_PR(perm, rot)
    # check rperm against the real rotation stage
    s0 = 0x0123456789abcdef0011223344556677
    chk = stage_rot(rot, 4, 4, 8)(s0)
    chk2 = stage_perm(rperm(rot), 16, 8)(s0)
    check(chk == chk2, "rotation by a multiple of 8 is not the byte permutation computed")
    same = {"RP": 0, "PR": 0}
    stages_M = stage_mix(M4, 4, 4, GF256)
    refs = {"RP": layer_cols([stage_perm(perm, 16, 8), stage_rot(rot, 4, 4, 8)][::-1] + [stages_M], 128),
            "PR": layer_cols([stage_perm(perm, 16, 8), stage_rot(rot, 4, 4, 8), stages_M], 128)}
    for r2 in itertools.product((0, 8, 16, 24), repeat=4):
        if not any(r2):
            continue
        rp2 = rperm(list(r2))
        inv = [0] * 16
        for i, v in enumerate(rp2):
            inv[v] = i
        # R2 first then P2 with the same product: rp2[p2[i]] = base_RP[i]  -> p2[i] = inv[base_RP[i]]
        p2 = [inv[base_RP[i]] for i in range(16)]
        N = [[0] * 4 for _ in range(4)]
        for o in range(16):
            N[p2[o] // 4][o // 4] += 1
        check(all(v == 1 for row in N for v in row) and p2 != list(range(16)), "alternative P not column-complete/non-identity")
        cols = layer_cols([stage_rot(list(r2), 4, 4, 8), stage_perm(p2, 16, 8), stages_M], 128)
        same["RP"] += cols == refs["RP"]
        # P2 first then R2: p2[rp2[i]] = base_PR[i] -> p2[j] = base_PR[inv[j]]
        p2 = [base_PR[inv[j]] for j in range(16)]
        cols = layer_cols([stage_perm(p2, 16, 8), stage_rot(list(r2), 4, 4, 8), stages_M], 128)
        same["PR"] += cols == refs["PR"]
    check(same["RP"] == 255 and same["PR"] == 255, f"redundancy counts {same}")
    print(f"   alternative (R', P') pairs giving an identical 128x128 layer: R then P: {same['RP']}/255, P then R: {same['PR']}/255")
    return same


# =====================================================================================================
# (c) frozen vectors
# =====================================================================================================
SEEDS = {"A": bytes(32), "B": bytes(range(32)), "C": b"\xff" * 32}


def my_vector(seed):
    rounds = generate(seed, 4)
    data = serialize(seed, rounds, 4)
    r0 = rounds[0]
    return {"first_block": hmac.new(seed, b"DCL-128/v4/profile" + struct.pack(">I", 0) + b"\x01", hashlib.sha256).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(), "length": len(data),
            "order": "-".join("".join(str(t) for t, _ in r) for r in rounds),
            "first_matrix": bytes(next(p for t, p in r0 if t == 4)).hex(),
            "first_permutation": list(next(p for t, p in r0 if t == 2)),
            "first_rotations": list(next(p for t, p in r0 if t == 3)),
            "final_state": bytes(forward(rounds, list(range(16)), bytes(range(128)))).hex()}


def parse_spec():
    txt = open(os.path.join(ROOT, "docs", "crypto", "GENERATOR_V4_SPECIFICATION.md"), encoding="utf-8").read()
    sec = txt[txt.index("## 7. Frozen vectors"):]
    rows = {}
    for line in sec.splitlines():
        if line.startswith("|") and not line.startswith("|---"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 4:
                rows[cells[0]] = cells[1:]
    out = {}
    for idx, name in enumerate("ABC"):
        g = lambda k: next(v[idx] for kk, v in rows.items() if kk.startswith(k))
        out[name] = {"first_block": g("first HMAC block"), "sha256": g("canonical profile SHA-256"), "order": g("round order"),
                     "first_matrix": g("first mixing matrix"), "first_permutation": [int(x) for x in g("first permutation").split(",")],
                     "first_rotations": [int(x) for x in g("first rotations").split(",")], "final_state": g("final state")}
    return out


def parse_cs():
    txt = open(os.path.join(ROOT, "tests", "DCL.Cryptography.Tests", "Generation", "GeneratorV4Tests.cs"), encoding="utf-8").read()
    blocks = re.findall(r"yield return\s*\[(.*?)\];", txt, re.S)
    assert len(blocks) == 3, len(blocks)
    out = {}
    for name, b in zip("ABC", blocks):
        seedexpr = b.strip().splitlines()[0]
        want = {"A": "new byte[32]", "B": "Enumerable.Range(0, 32)", "C": "0xFF"}[name]
        assert want in seedexpr, (name, seedexpr)
        h64 = re.findall(r'"([0-9a-f]{64})"', b)
        h32 = re.findall(r'"([0-9a-f]{32})"', b)
        order = re.findall(r'"(\d{5})"', b)
        arrs = re.findall(r"new byte\[\] \{([^}]*)\}", b)
        out[name] = {"first_block": h64[0], "sha256": h64[1], "order": "-".join(order), "first_matrix": h32[0],
                     "first_permutation": [int(x) for x in arrs[0].split(",")], "first_rotations": [int(x) for x in arrs[1].split(",")],
                     "final_state": h32[1]}
        assert len(order) == 8
    return out


def frozen_vectors():
    print("(c) frozen vectors: own regeneration vs spec section 7 vs C# GeneratorV4Tests.External_reference_vector")
    spec, cs = parse_spec(), parse_cs()
    fields = ("first_block", "sha256", "order", "first_matrix", "first_permutation", "first_rotations", "final_state")
    n = 0
    for name in "ABC":
        mine = my_vector(SEEDS[name])
        check(mine["length"] == 2505, f"vector {name} length {mine['length']}")
        for f in fields:
            n += 1
            check(mine[f] == spec[name][f], f"vector {name} {f}: own {mine[f]} != spec {spec[name][f]}")
            check(spec[name][f] == cs[name][f], f"vector {name} {f}: spec {spec[name][f]} != C# {cs[name][f]}")
            check(mine[f] == cs[name][f], f"vector {name} {f}: own != C#")
    print(f"   3 vectors x {len(fields)} fields = {n} comparisons own = spec = C#; length 2505 each")
    # also the oracle shipped with the repo (cross-check only, run in a subprocess to keep this file independent)
    return n


# =====================================================================================================
# (d) headline numbers
# =====================================================================================================
def headline(csvrows_all):
    print("(d) headline numbers of the spec vs data files")
    v3 = [r for k, r in csvrows_all.items() if k[0] == "3" and k[1] == "study"]
    n = len(v3)
    both5 = sum(1 for r in v3 if r["layer_b_diff"] == "5" and r["layer_b_lin"] == "5")
    both4 = sum(1 for r in v3 if r["layer_b_diff"] == "4" and r["layer_b_lin"] == "4")
    some3 = sum(1 for r in v3 if "3" in (r["layer_b_diff"], r["layer_b_lin"]))
    lt5 = n - both5
    mixed = sum(1 for r in v3 if {r["layer_b_diff"], r["layer_b_lin"]} == {"4", "5"})
    exact_all = all(r["layer_diff_exact"] == "1" and r["layer_lin_exact"] == "1" for r in v3)
    res = dict(v3_study_layers=n, both5=both5, both4=both4, some3=some3, below5=lt5, one4_one5=mixed, all_exact_flags=exact_all)
    print("   V3 study:", res)
    check(n == 8000 and lt5 == 7866 and some3 == 344 and both4 == 7515 and both5 == 134, "V3 headline counts differ from the spec")
    v4 = [r for k, r in csvrows_all.items() if k[0] == "4"]
    v4ok = sum(1 for r in v4 if r["layer_b_diff"] == "5" and r["layer_b_lin"] == "5")
    print(f"   V4 layers in m06_layers.csv (study + 3 holdouts): {v4ok}/{len(v4)} with B_diff = B_lin = 5")
    check(v4ok == len(v4) == 8000 + 3 * 1024, "V4 csv layers")
    js = json.load(open(os.path.join(ROOT, "docs", "crypto", "data", "m06_comparison_summary.json")))
    s = js["v3/study"]
    check(s["layer_b_diff"] == {"3": 185, "4": 7678, "5": 137} and s["layers_with_both_5"] == 134, "json v3/study")
    c1 = collections.Counter(r["layer_b_diff"] for r in v3)
    c2 = collections.Counter(r["layer_b_lin"] for r in v3)
    check(dict(c1) == s["layer_b_diff"] and dict(c2) == s["layer_b_lin"], "csv != json for v3/study")
    # 'word [F0,0F,F0,0F] rotated left by 4'
    v = int.from_bytes(bytes([0xF0, 0x0F, 0xF0, 0x0F]), "little")
    r = ((v << 4) | (v >> 28)) & 0xFFFFFFFF
    out = list(r.to_bytes(4, "little"))
    check(out == [0x00, 0xFF, 0x00, 0xFF], "rotation example")
    print(f"   rotation example F0 0F F0 0F <<< 4 = {[hex(x) for x in out]}")
    for fn in ("MULTI_ROUND_ANALYSIS.md", "PROFILE_EQUIVALENCE_ANALYSIS.md"):
        print(f"   docs/crypto/{fn} exists: {os.path.exists(os.path.join(ROOT, 'docs', 'crypto', fn))}")
    import glob
    print("   files matching m06_real_layers*:", glob.glob(os.path.join(ROOT, "**", "m06_real_layers*"), recursive=True))
    return res


import collections  # noqa: E402


def main():
    quick = "--quick" in sys.argv
    t0 = time.time()
    rng = random.Random(20260419)
    cfg_t2 = [(4, 0x13, 2, 2), (3, 0xB, 3, 2), (2, 0x7, 2, 4), (2, 0x7, 3, 3), (4, 0x13, 2, 2)]
    summary = {}
    summary["toy_theorem2"] = toy_theorem2(rng, cfg_t2, 12 if quick else 20)
    summary["toy_controls"] = toy_controls(rng, cfg_t2[:4], 4 if quick else 8)
    toy_trace_pairing(cfg_t2)
    summary["toy_prop4"] = {str(k): v for k, v in toy_prop4(rng, 10 if quick else 20).items()}
    summary["column_complete_counts"] = {str(k): v for k, v in count_column_complete().items()}
    rows = {}
    with open(os.path.join(ROOT, "docs", "crypto", "data", "m06_layers.csv"), newline="") as f:
        for r in csv.DictReader(f):
            rows[(r["version"], r["dataset"], r["index"], r["round"])] = r
    summary["headline"] = headline(rows)
    summary["frozen_comparisons"] = frozen_vectors()
    gtrace_check_real()
    summary["rp_redundancy"] = rp_redundancy()
    with Pool(max(1, (os.cpu_count() or 2) - 2)) as pool:
        a_, b_, c_ = real_v4_layers(pool, 4 if quick else 30, 4 if quick else 10)
        summary["v4_real"] = dict(profiles=a_, layers=b_, counts={str(k): v for k, v in c_.items()})
        summary["v3_control"] = v3_control(pool, rows, 8 if quick else 40)
        summary["prop4_real"] = {k: {str(a): b for a, b in v.items()} for k, v in prop4_real(pool, 24 if quick else 300).items()}
    print(f"elapsed {time.time()-t0:.0f}s")
    print("SUMMARY", json.dumps(summary, default=str, sort_keys=True))
    if FAILS:
        print(f"{len(FAILS)} FAILURES")
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
