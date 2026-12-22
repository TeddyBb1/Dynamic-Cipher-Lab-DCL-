#!/usr/bin/env python3
"""M06 structural-equivalence analysis of DCL-128 profiles (proposal question 3: affine-layer absorption).

Usage:
  python -I m06_equivalence.py                 full run (about 2-4 minutes), writes the JSON, exit code 1 on any failed check
  python -I m06_equivalence.py --selftest      reduced run (about 20 s), no file written
  python -I m06_equivalence.py --out PATH      choose the JSON path (default docs/crypto/data/m06_equivalence.json)
  python -I m06_equivalence.py --seeds N       sampled seeds per generator version (default 2048, minimum 2000 for the full run)

Written from GENERATOR_V2/V3/V4_SPECIFICATION.md and PROFILE_EQUIVALENCE_ANALYSIS.md. Uses the independent oracles
dcl_generator_v3_oracle.py / dcl_generator_v4_oracle.py / dcl_diffusion_oracle.py (standard library) and numpy (layer
matrices only). No timestamps, deterministic (fixed seeds), no network.

What is exact and what is sampled is recorded in the JSON under the key "status" of every number:
  exact      = proved in the document and (where a finite check exists) confirmed by exhaustive computation here
  bound      = proved upper bound (a proved free group action; further coincidences could only lower the count)
  sampled    = estimate from the sampled seeds
"""
import argparse
import hashlib
import itertools
import json
import math
import os
import random
import struct
import sys
import time
from fractions import Fraction

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dcl_diffusion_oracle as dd  # noqa: E402
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_generator_v4_oracle as v4  # noqa: E402

DEFAULT_OUT = os.path.normpath(os.path.join(HERE, "..", "..", "docs", "crypto", "data", "m06_equivalence.json"))
FAILURES = []


def check(cond, msg):
    if not cond:
        FAILURES.append(msg)
        print("CHECK FAILED:", msg)
    return cond


def lg(n):
    """log2 of a positive int or Fraction (arbitrary size)."""
    if isinstance(n, Fraction):
        return math.log2(n.numerator) - math.log2(n.denominator)
    return math.log2(n)


# ======================================================================================================== part A
# S-box level: automorphism group of the AES S-box in the sense of affine pairs, counts of tuples and tables.

GL8 = 1
for _i in range(8):
    GL8 *= (1 << 8) - (1 << _i)          # |GL(8,2)|
AGL8 = GL8 << 8                           # |AGL(8,2)| = 2^8 |GL(8,2)|

INV = [v3.ginv(x) for x in range(256)]    # x^254, 0 -> 0
AES = list(v3.AES)
LIN_C = [AES[INV[z]] ^ 0x63 for z in range(256)]   # linear part of the AES affine map: AES(x) = LIN_C(Inv(x)) ^ 0x63
PAR = [bin(x).count("1") & 1 for x in range(256)]
PAR_NP = np.array(PAR, dtype=np.uint8)
XS = np.arange(256, dtype=np.uint8)


def mat_from_table(f):
    """Rows (oracle convention: output bit i = parity(row[i] & x)) of the affine table f (linear part)."""
    rows = [0] * 8
    for j in range(8):
        img = f[1 << j] ^ f[0]
        for i in range(8):
            if (img >> i) & 1:
                rows[i] |= 1 << j
    return rows


def lin_table(rows):
    return [v3.apply_binary(rows, x) for x in range(256)]


def lin_table_np(rows):
    out = np.zeros(256, dtype=np.uint8)
    for i in range(8):
        out |= (PAR_NP[XS & rows[i]] << i).astype(np.uint8)
    return out


AES_NP = np.array(AES, dtype=np.uint8)


def sbox_np(a, u, b, v):
    return lin_table_np(b)[AES_NP[lin_table_np(a) ^ np.uint8(u)]] ^ np.uint8(v)


def random_gl8(rng):
    while True:
        rows = [rng.randrange(256) for _ in range(8)]
        if v3.rank8(rows) == 8:
            return rows


class PartialLinear:
    """Partial GF(2)-linear map on GF(2)^8 stored as an echelon basis of (x, image) pairs."""

    def __init__(self):
        self.b = [None] * 8

    def copy(self):
        n = PartialLinear()
        n.b = list(self.b)
        return n

    def dim(self):
        return sum(1 for e in self.b if e)

    def add(self, x, y):
        for p in range(7, -1, -1):
            if (x >> p) & 1 and self.b[p]:
                x ^= self.b[p][0]
                y ^= self.b[p][1]
        if x == 0:
            return 0 if y == 0 else -1
        self.b[x.bit_length() - 1] = (x, y)
        return 1

    def span(self):
        els = [(0, 0)]
        for e in self.b:
            if e:
                els += [(x ^ e[0], y ^ e[1]) for x, y in els]
        return els


def _propagate(A, N):
    """Inv o A o Inv = N (both linear). Pushes every known point of A to N and back until a fixpoint."""
    changed = True
    while changed:
        changed = False
        for x, y in A.span():
            if x:
                r = N.add(INV[x], INV[y])
                if r < 0:
                    return False
                changed |= r > 0
        for w, z in N.span():
            if w:
                r = A.add(INV[w], INV[z])
                if r < 0:
                    return False
                changed |= r > 0
    return True


def linear_automorphisms():
    """All linear bijections A of GF(2)^8 such that Inv o A o Inv is linear (Inv(0) = 0). Exhaustive search with
    constraint propagation; A(1) = 1 is imposed and the 255 scalings m_c o A (which preserve the property because
    Inv(c y) = c^-1 Inv(y)) are added afterwards. Returns (list of tables with A(1)=1, number found)."""
    sols = []

    def search(A, N):
        if not _propagate(A, N):
            return
        if A.dim() == 8 and N.dim() == 8:
            sols.append(dict(A.span()))
            return
        inspan = {x for x, _ in A.span()}
        x = next(x for x in range(1, 256) if x not in inspan)
        for y in range(1, 256):
            A2, N2 = A.copy(), N.copy()
            if A2.add(x, y) >= 0:
                search(A2, N2)

    A0, N0 = PartialLinear(), PartialLinear()
    A0.add(1, 1)
    search(A0, N0)
    tables = []
    for s in sols:
        t = [s[x] for x in range(256)]
        if sorted(t) == list(range(256)):
            tables.append(t)
    return tables


def part_a(quick):
    out = {}
    t0 = time.time()
    frob_ok = 0
    # necessity used to justify the search: DDT(Inv)[a][b] == 4 only for b = a^-1 (a != 0), so any (alpha, beta) with
    # beta Inv alpha = Inv maps the pair (a, a^-1) to (A a, (A a)^-1), i.e. Inv o A o Inv is linear
    ddt4_only_inverse = True
    for a in range(1, 256):
        cnt = {}
        for x in range(256):
            b = INV[x ^ a] ^ INV[x]
            cnt[b] = cnt.get(b, 0) + 1
        fours = [b for b, k in cnt.items() if k == 4]
        ddt4_only_inverse &= fours == [INV[a]] and max(cnt.values()) == 4
    check(ddt4_only_inverse, "DDT of Inv: the value 4 occurs only at b = a^-1 and is the maximum")
    out["ddt_value_4_only_at_inverse"] = bool(ddt4_only_inverse)
    base = linear_automorphisms()
    check(len(base) == 8, f"expected 8 automorphisms with A(1)=1, got {len(base)}")
    # identify them as Frobenius powers x -> x^(2^i)
    frob = []
    for i in range(8):
        frob.append([v3.gpow(x, 1 << i) if x else 0 for x in range(256)])
    for t in base:
        frob_ok += t in frob
    check(frob_ok == 8, "the 8 solutions with A(1)=1 are exactly the Frobenius powers")
    lam = []
    for c in range(1, 256):
        for t in base:
            lam.append([v3.gmul(c, y) for y in t])
    check(len({tuple(t) for t in lam}) == 2040, "2040 distinct linear automorphism tables")
    # every one is of the form x -> a x^(2^i)
    form_ok = 0
    for t in lam:
        a = t[1]
        form_ok += any(all(t[x] == v3.gmul(a, f[x]) for x in range(256)) for f in frob)
    check(form_ok == 2040, "every linear automorphism is x -> a x^(2^i)")
    # full affine check against the AES table: for every A and every u there is at most one affine beta
    lam_np = np.array(lam, dtype=np.int64)
    valid = []   # (index into lam, u)
    uarr = np.arange(256)
    bits = [1 << i for i in range(8)]
    for k in range(len(lam)):
        T = AES_NP[(lam_np[k][None, :] ^ uarr[:, None]).astype(np.int64)]       # T[u][x] = AES(A x ^ u)
        beta = np.zeros((256, 256), dtype=np.uint8)
        np.put_along_axis(beta, T.astype(np.int64), np.broadcast_to(AES_NP, (256, 256)), axis=1)   # beta[u][T[u][x]] = AES[x]
        lin = beta ^ beta[:, 0:1]
        recon = np.zeros((256, 256), dtype=np.uint8)
        for i in range(8):
            recon[:, (1 << i):(2 << i)] = recon[:, :(1 << i)] ^ lin[:, (1 << i):(1 << i) + 1]
        ok = np.all(recon == lin, axis=1)
        for u in np.nonzero(ok)[0]:
            valid.append((k, int(u)))
    check(len(valid) == 2040, f"|G| = 2040 affine pairs (alpha,beta) with beta AES alpha = AES, got {len(valid)}")
    check(all(u == 0 for _, u in valid), "all automorphisms have u = 0 (no translation part)")
    # materialise G as (alpha table, beta table)
    G = []
    for k, u in valid:
        al = [lam[k][x] ^ u for x in range(256)]
        T = [AES[al[x]] for x in range(256)]
        beta = [0] * 256
        for x in range(256):
            beta[T[x]] = AES[x]
        G.append((al, beta))
    sizeG = len(G)
    rng = random.Random(1234)
    n_tests = 60 if quick else 400
    same = 0
    for _ in range(n_tests):
        a, b = random_gl8(rng), random_gl8(rng)
        u, v = rng.randrange(256), rng.randrange(256)
        S = sbox_np(a, u, b, v)
        g1, g2 = G[rng.randrange(sizeG)]
        al = [g1[v3.apply_binary(a, x) ^ u] for x in range(256)]
        be = [None] * 256
        beta_tab = [v3.apply_binary(b, y) ^ v for y in range(256)]
        be = [beta_tab[g2[y]] for y in range(256)]
        a2, u2, b2, v2 = mat_from_table(al), al[0], mat_from_table(be), be[0]
        if v3.rank8(a2) == 8 and v3.rank8(b2) == 8 and np.array_equal(sbox_np(a2, u2, b2, v2), S) and (a2, u2, b2, v2) != (a, u, b, v):
            same += 1
    check(same >= n_tests - 1, f"group action on tuples preserves the S-box table ({same}/{n_tests}; identity element may repeat)")
    # tuples per table and number of tables
    tuples = GL8 * GL8 * 65536
    check(tuples % sizeG == 0, "|GL|^2 * 2^16 divisible by |G|")
    tables = tuples // sizeG
    out.update({
        "gl8_order": str(GL8), "gl8_log2": lg(GL8), "agl8_log2": lg(AGL8),
        "automorphism_group_order": sizeG,
        "automorphism_group_structure": "x -> a x^(2^i), a in GF(256)*, i in 0..7 on the input side; the output side is the conjugate; u = 0 and v determined; |G| = 255 * 8",
        "linear_automorphisms_found": len(lam),
        "affine_pairs_with_translation_part": 0,
        "sbox_parameter_tuples_A_u_B_v": str(tuples), "sbox_parameter_tuples_log2": lg(tuples),
        "distinct_sbox_tables_reachable": str(tables), "distinct_sbox_tables_log2": lg(tables),
        "tuples_per_table": sizeG, "bits_lost_in_sbox_table": lg(sizeG),
        "group_action_tests": n_tests, "group_action_tests_same_table": same,
        "seconds": round(time.time() - t0, 1), "status": "exact",
    })
    return out, G


# ======================================================================================================== generators with parameters

def gen_params(version, seed, with_tables=False):
    """Replays the V3/V4 generator and keeps (A, B, u, v, perm, rot, mat, x, y, order) of every round."""
    s = v4.Stream(seed) if version == 4 else v3.Stream(seed)
    rounds = []
    for _ in range(8):
        a = v3.draw_binary_matrix(s)
        b = v3.draw_binary_matrix(s)
        u = s.byte()
        v = s.byte()
        if version == 4:
            perm = v4.column_complete_perm(s)
            rot = v4.draw_rotations(s)
        else:
            for attempt in range(v3.MAX_CANDIDATES + 1):
                if attempt == v3.MAX_CANDIDATES:
                    raise v3.GenerationError("permutation cap")
                perm = s.shuffled(16)
                if perm != list(range(16)):
                    break
            for attempt in range(v3.MAX_CANDIDATES + 1):
                if attempt == v3.MAX_CANDIDATES:
                    raise v3.GenerationError("rotation cap")
                rot = [s.sample(32) for _ in range(4)]
                if any(rot):
                    break
        mat, xs, ys = v3.cauchy_matrix_from_stream(s)
        order = [2, 3, 4]
        for i in range(2, 0, -1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        d = dict(a=a, b=b, u=u, v=v, perm=perm, rot=rot, mat=mat, x=xs, y=ys, order=order)
        if with_tables:
            d["sub"] = v3.affine_sbox(a, u, b, v)
        rounds.append(d)
    return rounds


def to_oracle_rounds(P):
    out = []
    for d in P:
        params = {2: d["perm"], 3: d["rot"], 4: d["mat"]}
        out.append([(5, [])] + [(1, d["sub"])] + [(t, params[t]) for t in d["order"]])
    return out


def seed_of(version, i):
    return hashlib.sha256(b"DCL-M06-equivalence-v1" + bytes([version]) + struct.pack(">I", i)).digest()


# ======================================================================================================== part B
# Absorption: the family E_k of any V2+/V3/V4 profile equals an explicit "inversion network".

def apply_L(d, s):
    params = {2: d["perm"], 3: d["rot"], 4: d["mat"]}
    for t in d["order"]:
        s = v3.apply_stage(t, params[t], s)
    return s


def canonical_eval(P, state, keys):
    """Evaluates the profile through the canonical form
         E_k = Out o Inv16 o (+kappa_8) o T_7 o Inv16 o ... o T_1 o Inv16 o (+kappa_1) o A_1
       with T_r = (I x A_{r+1}) L_r (I x B_r Mc), kappa_{r+1} = A_{r+1}(L_r(v'_r) + k_{r+1}) + u_{r+1},
       v'_r = B_r(0x63) + v_r, Mc = linear part of the AES affine map; every S-box layer is the plain inversion."""
    lin_b = []
    vp = []
    for d in P:
        lin_b.append([v3.apply_binary(d["b"], LIN_C[z]) for z in range(256)])   # z -> B(Mc(z))
        vp.append(v3.apply_binary(d["b"], 0x63) ^ d["v"])
    kappa = []
    for r, d in enumerate(P):
        k = list(keys[16 * r:16 * r + 16])
        if r == 0:
            kap = [v3.apply_binary(d["a"], x) ^ d["u"] for x in k]
        else:
            prev = apply_L(P[r - 1], [vp[r - 1]] * 16)
            kap = [v3.apply_binary(d["a"], p ^ x) ^ d["u"] for p, x in zip(prev, k)]
        kappa.append(kap)
    z = [INV[v3.apply_binary(P[0]["a"], x) ^ kk] for x, kk in zip(state, kappa[0])]
    for r in range(7):
        w = [lin_b[r][x] for x in z]
        w = apply_L(P[r], w)
        w = [v3.apply_binary(P[r + 1]["a"], x) for x in w]
        z = [INV[x ^ kk] for x, kk in zip(w, kappa[r + 1])]
    w = [lin_b[7][x] for x in z]
    w = apply_L(P[7], w)
    c8 = apply_L(P[7], [vp[7]] * 16)
    return [x ^ c for x, c in zip(w, c8)]


def part_b(quick):
    out = {}
    rng = random.Random(77)
    counts = {}
    for version in (3, 4):
        ok = n = 0
        match_oracle = 0
        for i in range(8 if quick else 40):
            seed = seed_of(version, 100000 + i)
            P = gen_params(version, seed, with_tables=True)
            oracle = (v4.generate_v4 if version == 4 else v3.generate_v3)(seed)
            match_oracle += to_oracle_rounds(P) == oracle
            for _ in range(3):
                keys = bytes(rng.randrange(256) for _ in range(128))
                st = [rng.randrange(256) for _ in range(16)]
                n += 1
                ok += v3.forward(oracle, st, keys) == canonical_eval(P, st, keys)
        counts[f"v{version}"] = {"profiles_checked": (8 if quick else 40), "evaluations": n, "canonical_form_equal": ok,
                                 "replay_equals_oracle": match_oracle}
        check(ok == n, f"canonical form equals the profile (V{version}): {ok}/{n}")
        check(match_oracle == (8 if quick else 40), f"parameter replay equals oracle (V{version})")
    out["canonical_form_verification"] = counts

    # scalar gauge: (S, L) -> (m_c o S, L o m_c^-1) leaves the round function L o S unchanged and stays in the generator image (V4)
    gauge_ok = gauge_n = 0
    for i in range(10 if quick else 60):
        P = gen_params(4, seed_of(4, 200000 + i), with_tables=True)
        for d in P[:3]:
            c = rng.randrange(1, 256)
            ci = INV[c]
            S2 = [v3.gmul(c, y) for y in d["sub"]]
            mat2 = [v3.gmul(ci, m) for m in d["mat"]]
            xs2 = [v3.gmul(c, x) for x in d["x"]]
            ys2 = [v3.gmul(c, y) for y in d["y"]]
            cauchy2 = [INV[a ^ b] for a in xs2 for b in ys2]
            d2 = dict(d)
            d2["mat"] = mat2
            for _ in range(4):
                st = [rng.randrange(256) for _ in range(16)]
                a = apply_L(d, [d["sub"][x] for x in st])
                b = apply_L(d2, [S2[x] for x in st])
                gauge_n += 1
                gauge_ok += (a == b) and (mat2 == cauchy2)
    check(gauge_ok == gauge_n, f"scalar gauge keeps the round function ({gauge_ok}/{gauge_n})")
    out["scalar_gauge_round_function_checks"] = {"checks": gauge_n, "equal": gauge_ok}

    # Frobenius relation on T = (I x A) L (I x B): (A F^-1, F L F^-1 = L^sigma, F B) gives the same T (V4 layers)
    sq = [v3.gmul(x, x) for x in range(256)]
    sqrt = [0] * 256
    for x in range(256):
        sqrt[sq[x]] = x
    fr_ok = fr_n = 0
    for i in range(6 if quick else 40):
        P = gen_params(4, seed_of(4, 300000 + i))
        d = P[0]
        a, b = random_gl8(rng), random_gl8(rng)
        d2 = dict(d)
        d2["mat"] = [v3.gmul(m, m) for m in d["mat"]]
        for _ in range(4):
            z = [rng.randrange(256) for _ in range(16)]
            t1 = [v3.apply_binary(a, x) for x in apply_L(d, [v3.apply_binary(b, x) for x in z])]
            t2 = [v3.apply_binary(a, sqrt[x]) for x in apply_L(d2, [sq[v3.apply_binary(b, x)] for x in z])]
            fr_n += 1
            fr_ok += t1 == t2
    check(fr_ok == fr_n, f"Frobenius relation on T ({fr_ok}/{fr_n})")
    out["frobenius_relation_checks"] = {"checks": fr_n, "equal": fr_ok}
    out["status"] = "exact (finite checks of proved identities)"
    return out


# ======================================================================================================== part C: layers

BASIS = np.zeros((128, 16), dtype=np.uint8)
for _p in range(128):
    BASIS[_p, _p // 8] = 1 << (_p % 8)
MULNP = np.array(dd.MUL, dtype=np.uint8)


def apply_np(t, p, st):
    if t == 2:
        return st[:, np.array(p)]
    if t == 3:
        w = np.ascontiguousarray(st).view("<u4").reshape(-1, 4)
        n = np.array(p, dtype=np.uint32)
        w = (w << n) | (w >> ((np.uint32(32) - n) & np.uint32(31)))
        return np.ascontiguousarray(w.astype("<u4")).view(np.uint8).reshape(-1, 16)
    if t == 4:
        c = st.reshape(-1, 4, 4)
        m = np.array(p, dtype=np.uint8).reshape(4, 4)
        out = np.zeros_like(c)
        for row in range(4):
            acc = np.zeros(c.shape[:2], dtype=np.uint8)
            for j in range(4):
                acc ^= MULNP[m[row, j]][c[:, :, j]]
            out[:, :, row] = acc
        return out.reshape(-1, 16)
    raise ValueError(t)


def layer_mat(stages):
    st = BASIS
    for t, p in stages:
        st = apply_np(t, p, st)
    return st


def layer_hash(stages):
    return hashlib.blake2b(layer_mat(stages).tobytes(), digest_size=16).digest()


def stages_of(d):
    params = {2: d["perm"], 3: d["rot"], 4: d["mat"]}
    return [(t, params[t]) for t in d["order"]]


def rot_idx(s):
    """Byte index vector (out[i] = in[idx[i]]) of RotateWords32 with byte shifts s[w] (left rotation by 8 s[w] bits)."""
    return [4 * w + (i - s[w]) % 4 for w in range(4) for i in range(4)]


def compose(f, g):
    """first f then g (index vectors, out[i] = in[idx[i]])."""
    return [f[g[i]] for i in range(16)]


def inverse(f):
    r = [0] * 16
    for i, x in enumerate(f):
        r[x] = i
    return r


def is_column_complete(p):
    N = [[0] * 4 for _ in range(4)]
    for o in range(16):
        N[p[o] // 4][o // 4] += 1
    return all(v == 1 for row in N for v in row)


def cauchy_ok(m):
    """True iff the 4x4 matrix m (16 list) is 1/(x_i + y_j) for 8 pairwise distinct x_i, y_j."""
    n = [[INV[m[4 * i + j]] if m[4 * i + j] else 0 for j in range(4)] for i in range(4)]
    if any(m[k] == 0 for k in range(16)):
        return False
    for i in range(4):
        for j in range(4):
            if n[i][j] ^ n[i][0] ^ n[0][j] ^ n[0][0]:
                return False
    a = [n[i][0] for i in range(4)]
    b = [n[0][j] ^ n[0][0] for j in range(4)]
    return len(set(a)) == 4 and len(set(b)) == 4


def matmul4(A, B):
    return [[_xor_all(dd.MUL[A[i][k]][B[k][j]] for k in range(4)) for j in range(4)] for i in range(4)]


def _xor_all(it):
    r = 0
    for x in it:
        r ^= x
    return r


def as4(m):
    return [m[4 * i:4 * i + 4] for i in range(4)]


def flat(M):
    return [x for row in M for x in row]


def Xmat(d):
    return [[1 if j == (i - d) % 4 else 0 for j in range(4)] for i in range(4)]


def Pimat(pi):
    return [[1 if j == pi[i] else 0 for j in range(4)] for i in range(4)]


def transpose4(M):
    return [[M[j][i] for j in range(4)] for i in range(4)]


PI4 = list(itertools.permutations(range(4)))


def pi_blocks_idx(pi_list):
    """(I x Pi) with a possibly different permutation per column: out[4c+i] = in[4c+pi_c[i]]."""
    return [4 * c + pi_list[c][i] for c in range(4) for i in range(4)]


# class abstraction of a V4 layer -----------------------------------------------------------------
ORDER_CLASS = {(2, 3, 4): ("L", "adj1"), (3, 2, 4): ("L", "adj2"), (2, 4, 3): ("L", "mid"),
               (4, 2, 3): ("R", "adj1"), (4, 3, 2): ("R", "adj2"), (3, 4, 2): ("R", "mid")}


def abstract_v4(d):
    """-> (class 'L' or 'R', s (4 byte shifts), M (16), rho (index vector, column-complete))."""
    key = tuple(d["order"])
    cls, kind = ORDER_CLASS[key]
    R = rot_idx([r // 8 for r in d["rot"]])
    P = d["perm"]
    if kind == "mid":
        return cls, [r // 8 for r in d["rot"]], list(d["mat"]), list(P)
    # P and R adjacent: product in application order
    first = P if (key[0] == 2 or (key[0] == 4 and key[1] == 2)) else R
    if key in ((2, 3, 4), (4, 2, 3)):
        rho = compose(P, R)
    else:
        rho = compose(R, P)
    return cls, [0, 0, 0, 0], list(d["mat"]), rho


def realize_v4(cls, s, M, rho, rng):
    """A real generator draw (stages) with the abstract content; for s = 0 the rotation is a random non-zero vector."""
    if any(s):
        rot = [8 * x for x in s]
        if cls == "L":
            return [(2, list(rho)), (4, list(M)), (3, rot)]
        return [(3, rot), (4, list(M)), (2, list(rho))]
    while True:
        sr = [rng.randrange(4) for _ in range(4)]
        if any(sr):
            break
    Ridx = rot_idx(sr)
    Pd = [0] * 16                      # compose(Pd, R) = rho  =>  Pd[R[i]] = rho[i]
    for i in range(16):
        Pd[Ridx[i]] = rho[i]
    rot = [8 * x for x in sr]
    if cls == "L":
        return [(2, Pd), (3, rot), (4, list(M))]
    return [(4, list(M)), (2, Pd), (3, rot)]


def group_images(cls, s, M, rho):
    """The 96 abstract images under Z4 x S4 (see PROFILE_EQUIVALENCE_ANALYSIS.md section 5)."""
    M4 = as4(M)
    out = []
    for d in range(4):
        for pi in PI4:
            s2 = [(x - d) % 4 for x in s]
            Pm = Pimat(pi)
            Pidx = pi_blocks_idx([pi] * 4)
            if cls == "L":
                M2 = flat(matmul4(matmul4(Xmat(d), M4), transpose4(Pm)))
                rho2 = compose(rho, Pidx)
            else:
                M2 = flat(matmul4(matmul4(Pm, M4), Xmat(d)))
                rho2 = compose(inverse(Pidx), rho)
            out.append((s2, M2, rho2))
    return out


def stab_nontrivial_v4(M, cls="L"):
    """True iff some (d, pi) != (0, id) fixes M (index-permutation test)."""
    M4 = as4(M)
    for d in range(4):
        for pi in PI4:
            if d == 0 and pi == (0, 1, 2, 3):
                continue
            if cls == "L":
                same = all(M4[(i - d) % 4][pi[j]] == M4[i][j] for i in range(4) for j in range(4))
            else:
                same = all(M4[pi[i]][(j + d) % 4] == M4[i][j] for i in range(4) for j in range(4))
            if same:
                return True
    return False


# exact counts (formulas) -------------------------------------------------------------------------
def counts_formulas():
    c = {}
    CC = 24 ** 8
    ordered_xy = 1
    for i in range(8):
        ordered_xy *= 256 - i
    Mset = ordered_xy // 256                                  # |M| (translation x -> x+t, y -> y+t gives the same matrix)
    S_sym = 3 * 255 * 254 * 252 * 250                        # matrices with a non-trivial stabiliser in Z4 x S4
    sum_inv_stab3 = Fraction(Mset - S_sym) + Fraction(S_sym, 8)
    left = Fraction(256 * CC, 96) * sum_inv_stab3
    check(left.denominator == 1, "left-class count is an integer")
    left_generic = Fraction(256 * CC * Mset, 96)
    v4_layers = 2 * left
    v4_layers_generic = 2 * left_generic
    raw_v4 = CC * 255 * ordered_xy * 6
    v4_sbox_tuples = GL8 * GL8 * 65536
    c["v4"] = dict(
        column_complete_permutations=CC, rotation_vectors=255, cauchy_ordered_8tuples=ordered_xy, cauchy_matrices=Mset,
        symmetric_cauchy_matrices=S_sym, orders=6,
        raw_parameter_draws_per_round_excluding_sbox=raw_v4,
        distinct_layers_per_round=int(v4_layers), distinct_layers_generic_formula=int(v4_layers_generic),
        left_class_layers=int(left), right_class_layers=int(left),
        raw_over_distinct=Fraction(raw_v4) / v4_layers)
    # V3 (bounds)
    f16 = math.factorial(16)
    raw_v3 = (f16 - 1) * ((1 << 20) - 1) * ordered_xy * 6
    adj = Fraction(Mset * 4096 * f16, 4)                      # one adjacent order: (M, rho in {R_b Y}) modulo the Z4 byte shift
    mid = Fraction(Mset * (1 << 20) * f16, 96)                 # one order with M between R and P, modulo Z4 x S4
    v3_bound = 4 * adj + 2 * mid
    c["v3"] = dict(permutations=f16 - 1, rotation_vectors=(1 << 20) - 1, orders=6, raw_parameter_draws_per_round_excluding_sbox=raw_v3,
                   distinct_layers_upper_bound_per_round=int(v3_bound), raw_over_bound=Fraction(raw_v3) / v3_bound)
    return c, dict(CC=CC, Mset=Mset, ordered_xy=ordered_xy, v4_layers=v4_layers, v3_bound=v3_bound, raw_v4=raw_v4, raw_v3=raw_v3)


def analog_checks():
    """Finite-field analogues of the combinatorial claims (exhaustive)."""
    out = {}
    # column-complete permutations of k columns of k bytes: (k!)^(2k)   (k = 2, 3)
    res = {}
    for k in (2, 3):
        n = 0
        for p in itertools.permutations(range(k * k)):
            N = [[0] * k for _ in range(k)]
            for o in range(k * k):
                N[p[o] // k][o // k] += 1
            n += all(v == 1 for row in N for v in row)
        res[k] = (n, math.factorial(k) ** (2 * k))
        check(n == math.factorial(k) ** (2 * k), f"column-complete count k={k}: {n}")
    out["column_complete_counts_small_k"] = {str(k): {"enumerated": a, "formula": b} for k, (a, b) in res.items()}
    # GF(8): all 8! ordered (x0..x3, y0..y3); Cauchy matrices and symmetry counts
    def gm8(a, b):
        p = 0
        for _ in range(3):
            if b & 1:
                p ^= a
            a <<= 1
            if a & 8:
                a ^= 0xB
            b >>= 1
        return p
    inv8 = [0] * 8
    for a in range(1, 8):
        for b in range(1, 8):
            if gm8(a, b) == 1:
                inv8[a] = b
    tuples = np.array(list(itertools.permutations(range(8))), dtype=np.int64)       # (40320, 8)
    xs, ys = tuples[:, :4], tuples[:, 4:]
    inv8n = np.array(inv8)
    Mall = inv8n[xs[:, :, None] ^ ys[:, None, :]]                                    # (n, 4, 4)
    distinct = len({m.tobytes() for m in Mall.astype(np.uint8)})
    check(distinct == 40320 // 8, "GF(8) analogue: distinct Cauchy matrices = tuples / q")
    symL = np.zeros(len(Mall), dtype=bool)
    symR = np.zeros(len(Mall), dtype=bool)
    rows = np.arange(4)
    for d in range(4):
        for pi in PI4:
            if d == 0 and pi == (0, 1, 2, 3):
                continue
            pi_a = np.array(pi)
            ML = Mall[:, (rows - d) % 4, :][:, :, pi_a]                              # M[(i-d)%4][pi[j]]
            symL |= np.all(ML == Mall, axis=(1, 2))
            MR = Mall[:, pi_a, :][:, :, (rows + d) % 4]                               # M[pi[i]][(j+d)%4]
            symR |= np.all(MR == Mall, axis=(1, 2))
    q = 8
    pred = 3 * q * (q - 1) * (q - 2) * (q - 4) * (q - 6)
    check(int(symL.sum()) == pred and int(symR.sum()) == pred, f"GF(8) analogue symmetric tuples {int(symL.sum())}/{int(symR.sum())} vs {pred}")
    out["gf8_analogue"] = {"ordered_tuples": 40320, "distinct_cauchy_matrices": distinct, "symmetric_tuples_left": int(symL.sum()),
                           "symmetric_tuples_right": int(symR.sum()), "formula_3q(q-1)(q-2)(q-4)(q-6)": pred}
    return out


def slice_test(cls, quick, rng):
    """Exhaustive 'no extra coincidence' test on a slice closed under the subgroup Z4 x <(0 1)> of the relation group:
       s in Z4^4, M' in orbit of M0, rho = (blockwise {id,(01)}) rho0. Expected distinct layers = size / 8."""
    P = gen_params(4, seed_of(4, 400000 + (0 if cls == "L" else 1)))
    M0 = list(P[0]["mat"])
    rho0 = list(P[1]["perm"])
    M4 = as4(M0)
    swap = (1, 0, 2, 3)
    ident = (0, 1, 2, 3)
    Ms = []
    for d in range(4):
        for pi in (ident, swap):
            Pm = Pimat(pi)
            if cls == "L":
                Ms.append((d, pi, flat(matmul4(matmul4(Xmat(d), M4), transpose4(Pm)))))
            else:
                Ms.append((d, pi, flat(matmul4(matmul4(Pm, M4), Xmat(d)))))
    shifts = list(itertools.product(range(4), repeat=4))
    cols = list(itertools.product((ident, swap), repeat=4))
    if quick:
        rng.shuffle(shifts)
        shifts = shifts[:64]
        cols = cols[:8]
    seen = set()
    n = 0
    for s in shifts:
        for _, _, Mx in Ms:
            for pis in cols:
                Pidx = pi_blocks_idx(list(pis))
                rho = compose(rho0, Pidx) if cls == "L" else compose(inverse(Pidx), rho0)
                stages = realize_v4(cls, list(s), Mx, rho, random.Random(5))
                seen.add(layer_hash(stages))
                n += 1
    return n, len(seen), seen


def part_c_structure(quick):
    out = {}
    rng = random.Random(4242)
    # numpy layer builder against the diffusion oracle
    ok = 0
    for i in range(4):
        for version in (3, 4):
            P = gen_params(version, seed_of(version, 500000 + i), with_tables=True)
            for d in P[:2]:
                rd = to_oracle_rounds([d])[0]
                cols = dd.round_linear_columns(rd)
                mine = layer_mat(stages_of(d))
                ok += all(int.from_bytes(bytes(mine[p]), "little") == cols[p] for p in range(128))
    check(ok == 16, f"numpy layer matrices equal the diffusion oracle ({ok}/16)")
    out["numpy_vs_oracle_layers"] = {"compared": 16, "equal": ok}

    # V4 relations on sampled rounds
    n_seeds = 12 if quick else 120
    rel = dict(rounds=0, abstract_roundtrip=0, adjacent_new_rotation=0, group_images=0, group_images_equal=0, realizable=0)
    for i in range(n_seeds):
        P = gen_params(4, seed_of(4, 600000 + i))
        for d in P:
            rel["rounds"] += 1
            h = layer_hash(stages_of(d))
            cls, s, M, rho = abstract_v4(d)
            rel["abstract_roundtrip"] += layer_hash(realize_v4(cls, s, M, rho, rng)) == h
            if ORDER_CLASS[tuple(d["order"])][1] != "mid":
                rel["adjacent_new_rotation"] += layer_hash(realize_v4(cls, s, M, rho, rng)) == h
            if rel["rounds"] <= (3 if quick else 30):     # all 96 images for a subset of rounds
                for s2, M2, rho2 in group_images(cls, s, M, rho):
                    rel["group_images"] += 1
                    h2 = layer_hash(realize_v4(cls, s2, M2, rho2, rng))
                    rel["group_images_equal"] += h2 == h
                    rel["realizable"] += cauchy_ok(M2) and is_column_complete(rho2)
    check(rel["abstract_roundtrip"] == rel["rounds"], "V4 abstraction round trip")
    check(rel["group_images_equal"] == rel["group_images"], "V4: all 96 group images give the same layer")
    check(rel["realizable"] == rel["group_images"], "V4: all images are generator-realisable (Cauchy, column-complete)")
    out["v4_relation_checks"] = rel

    # exhaustive slice tests (no extra coincidences)
    sl = {}
    for cls in ("L", "R"):
        n, distinct, seen = slice_test(cls, quick, rng)
        expected = n // 8 if not quick else None
        sl[cls] = {"triples": n, "distinct_layers": distinct, "predicted_triples_div_8": n // 8}
        if not quick:
            check(distinct == n // 8, f"slice {cls}: distinct {distinct} vs predicted {n // 8}")
        sl[cls + "_hashes"] = seen
    check(not (sl["L_hashes"] & sl["R_hashes"]), "left-class and right-class layers are disjoint (slice)")
    out["v4_exhaustive_slice"] = {"L": sl["L"], "R": sl["R"], "left_right_overlap": len(sl["L_hashes"] & sl["R_hashes"]),
                                  "slice_description": "s in Z4^4, M' in {X_d M Pi^-1 : d in Z4, pi in {id,(01)}} (8), rho in blockwise {id,(01)}^4 rho0 (16); group of order 8 acts freely"}
    # V3 relations (bounds): byte part of the rotation is absorbed by P; uniform byte shift and S4 absorbed for M between R and P
    r3 = dict(adjacent_checked=0, adjacent_equal=0, middle_checked=0, middle_equal=0)
    for i in range(10 if quick else 60):
        P = gen_params(3, seed_of(3, 700000 + i))
        for d in P:
            key = tuple(d["order"])
            h = layer_hash(stages_of(d))
            cls, kind = ORDER_CLASS[key]
            if kind != "mid":
                # replace the byte part (multiple of 8) of every rotation amount; P absorbs it
                r = d["rot"]
                new = [(x % 8) + 8 * rng.randrange(4) for x in r]
                # byte part of R: X with shifts q_w = r_w // 8 ; R = R_b o X (commuting); new R' = R_b o X'.
                q = [x // 8 for x in r]
                q2 = [x // 8 for x in new]
                Xold, Xnew = rot_idx(q), rot_idx(q2)
                # layer uses either "P then R" (key positions) or "R then P"; the byte part X is adjacent to P through R_b
                P0 = d["perm"]
                # R = Rb o X (X first). Product P-then-R: out = R(P(s)); X acts after P -> P' with X' P' = X P  (X' after)
                if key in ((2, 3, 4), (4, 2, 3)):       # P then R
                    # P' = P then (X then X'^-1) as index composition
                    P2 = compose(compose(P0, Xold), inverse(Xnew))
                else:                                       # R then P ; X acts before P
                    P2 = compose(compose(inverse(Xnew), Xold), P0)
                d2 = dict(d)
                d2["rot"], d2["perm"] = new, P2
                r3["adjacent_checked"] += 1
                r3["adjacent_equal"] += layer_hash(stages_of(d2)) == h
            else:
                dd_ = rng.randrange(4)
                pi = PI4[rng.randrange(24)]
                M4 = as4(d["mat"])
                Pm = Pimat(pi)
                Pidx = pi_blocks_idx([pi] * 4)
                rot2 = [(x - 8 * dd_) % 32 for x in d["rot"]]
                d2 = dict(d)
                d2["rot"] = rot2
                if cls == "L":
                    d2["mat"] = flat(matmul4(matmul4(Xmat(dd_), M4), transpose4(Pm)))
                    d2["perm"] = compose(d["perm"], Pidx)
                else:
                    d2["mat"] = flat(matmul4(matmul4(Pm, M4), Xmat(dd_)))
                    d2["perm"] = compose(inverse(Pidx), d["perm"])
                r3["middle_checked"] += 1
                r3["middle_equal"] += layer_hash(stages_of(d2)) == h
    check(r3["adjacent_equal"] == r3["adjacent_checked"], f"V3 adjacent byte-part absorption {r3['adjacent_equal']}/{r3['adjacent_checked']}")
    check(r3["middle_equal"] == r3["middle_checked"], f"V3 middle-order Z4xS4 relation {r3['middle_equal']}/{r3['middle_checked']}")
    out["v3_relation_checks"] = r3
    out["analogues"] = analog_checks()
    return out


# ======================================================================================================== part D: sampling

def sample_version(version, n_seeds):
    t0 = time.time()
    layer_h = set()
    pr_h = set()
    pair_param = set()
    sbox_h = set()
    mat_set = set()
    rot_set = set()
    perm_set = set()
    order_ct = {}
    adj = 0
    total = 0
    sym = 0
    cc_bad = 0
    byte_aligned_rounds = 0
    tuples_set = set()
    for i in range(n_seeds):
        P = gen_params(version, seed_of(version, i))
        for d in P:
            total += 1
            stg = stages_of(d)
            layer_h.add(layer_hash(stg))
            key = tuple(d["order"])
            order_ct[key] = order_ct.get(key, 0) + 1
            pr_stages = [(t, p) for t, p in stg if t in (2, 3)]
            if ORDER_CLASS[key][1] != "mid":
                adj += 1
            pr_h.add(layer_hash(pr_stages))
            pair_param.add((tuple(d["perm"]), tuple(d["rot"])))
            mat_set.add(tuple(d["mat"]))
            rot_set.add(tuple(d["rot"]))
            perm_set.add(tuple(d["perm"]))
            sbox_h.add(sbox_np(d["a"], d["u"], d["b"], d["v"]).tobytes())
            tuples_set.add((tuple(d["a"]), d["u"], tuple(d["b"]), d["v"]))
            if version == 4:
                cc_bad += not is_column_complete(d["perm"])
                sym += stab_nontrivial_v4(d["mat"], "L")
            else:
                byte_aligned_rounds += all(r % 8 == 0 for r in d["rot"])
    r = dict(seeds=n_seeds, rounds=total, distinct_layer_matrices=len(layer_h), distinct_layer_fraction=len(layer_h) / total,
             distinct_perm_rotation_products=len(pr_h), distinct_perm_rotation_product_fraction=len(pr_h) / total,
             distinct_perm_rotation_parameter_pairs=len(pair_param), distinct_cauchy_matrices=len(mat_set),
             distinct_rotation_vectors_observed=len(rot_set), distinct_permutations_observed=len(perm_set),
             distinct_sbox_tables=len(sbox_h), distinct_sbox_parameter_tuples=len(tuples_set),
             rounds_with_R_adjacent_to_P=adj, fraction_R_adjacent_to_P=adj / total,
             order_counts={"".join(map(str, k)): v for k, v in sorted(order_ct.items())},
             log2_distinct_layers_sampled_lower_bound=math.log2(len(layer_h)),
             seconds=round(time.time() - t0, 1), status="sampled")
    if version == 4:
        r["non_column_complete_permutations"] = cc_bad
        r["cauchy_matrices_with_nontrivial_stabiliser"] = sym
    else:
        r["rounds_with_all_rotations_byte_aligned"] = byte_aligned_rounds
    return r


# ======================================================================================================== bottom line

def bottom_line(F, partA):
    v4f, v3f = F[0]["v4"], F[0]["v3"]
    base = F[1]
    sbox_tables = int(partA["distinct_sbox_tables_reachable"])
    out = {}
    # round function level (S, L) modulo the scalar gauge
    out["v4_distinct_round_functions_per_round_log2"] = lg(sbox_tables) + lg(v4f["distinct_layers_per_round"]) - lg(255)
    out["v4_distinct_round_functions_status"] = "bound (upper)"
    # T-points: (I x A) L (I x B') modulo (255 x 255 x 8) literal relations
    pts4 = 2 * lg(GL8) + lg(v4f["distinct_layers_per_round"]) - lg(255 * 255 * 8)
    pts3 = 2 * lg(GL8) + lg(v3f["distinct_layers_upper_bound_per_round"])
    out["v4_T_points_per_round_log2"] = pts4
    out["v3_T_points_per_round_log2"] = pts3
    out["v4_family_classes_log2_upper_bound"] = 7 * pts4 - 8 * lg(2040)
    out["v3_family_classes_log2_upper_bound"] = 7 * pts3 - 8 * lg(2040)
    out["seed_space_log2"] = 256
    out["v4_raw_parameter_bits_per_profile"] = 8 * (lg(sbox_tables) * 0 + 2 * lg(GL8) + 16 + lg(base["raw_v4"]))
    out["v3_raw_parameter_bits_per_profile"] = 8 * (2 * lg(GL8) + 16 + lg(base["raw_v3"]))
    out["v4_distinct_profile_content_log2_upper_bound"] = 8 * (lg(sbox_tables) + lg(v4f["distinct_layers_per_round"]))
    out["v3_distinct_profile_content_log2_upper_bound"] = 8 * (lg(sbox_tables) + lg(v3f["distinct_layers_upper_bound_per_round"]))
    out["status"] = "bound (upper); all counts are of distinct mathematical objects, none is a security level"
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--seeds", type=int, default=2048)
    args = ap.parse_args()
    quick = args.selftest
    n_seeds = 40 if quick else max(args.seeds, 2000)
    t0 = time.time()
    res = {"title": "M06 structural equivalence of DCL-128 profiles", "quick_mode": quick}
    print("A: S-box automorphism group and table counts ...")
    partA, _G = part_a(quick)
    res["sbox"] = partA
    print(f"   |G| = {partA['automorphism_group_order']}, distinct tables 2^{partA['distinct_sbox_tables_log2']:.3f} ({partA['seconds']} s)")
    print("B: absorption (canonical inversion network) ...")
    res["absorption"] = part_b(quick)
    print("C: layer counts and relations ...")
    F = counts_formulas()
    res["formulas"] = json.loads(json.dumps(F[0], default=lambda x: str(x) if not isinstance(x, (int, float)) else x))
    for v in ("v4", "v3"):
        for k, val in list(F[0][v].items()):
            if isinstance(val, Fraction):
                res["formulas"][v][k] = float(val)
            elif isinstance(val, int) and val > (1 << 53):
                res["formulas"][v][k] = str(val)
    for v, key in (("v4", "distinct_layers_per_round"), ("v3", "distinct_layers_upper_bound_per_round")):
        res["formulas"][v]["log2_" + key] = lg(F[0][v][key])
        res["formulas"][v]["log2_raw_draws"] = lg(F[0][v]["raw_parameter_draws_per_round_excluding_sbox"])
    res["formulas"]["v4"]["status"] = "exact (modulo the proved stabiliser correction; generic formula differs by a relative 2^-22)"
    res["formulas"]["v3"]["status"] = "bound (upper)"
    res["structure_checks"] = part_c_structure(quick)
    print(f"D: sampling {n_seeds} seeds for V3 and V4 ...")
    res["sampled"] = {"v3": sample_version(3, n_seeds), "v4": sample_version(4, n_seeds)}
    for v in ("v3", "v4"):
        s = res["sampled"][v]
        print(f"   {v}: rounds {s['rounds']}, distinct layers {s['distinct_layer_matrices']}, distinct PR products {s['distinct_perm_rotation_products']}, R adjacent {s['fraction_R_adjacent_to_P']:.4f}")
    check(res["sampled"]["v4"]["distinct_layer_matrices"] == res["sampled"]["v4"]["rounds"], "no V4 layer collision in the sample")
    check(res["sampled"]["v3"]["distinct_layer_matrices"] == res["sampled"]["v3"]["rounds"], "no V3 layer collision in the sample")
    check(res["sampled"]["v4"]["non_column_complete_permutations"] == 0, "all sampled V4 permutations column-complete")
    check(res["sampled"]["v4"]["cauchy_matrices_with_nontrivial_stabiliser"] == 0, "no sampled Cauchy matrix has a symmetry (expected frequency 2^-22)")
    res["bottom_line"] = bottom_line(F, partA)
    res["failed_checks"] = list(FAILURES)
    res["seconds_total"] = round(time.time() - t0, 1)
    print("bottom line (log2):", {k: (round(v, 2) if isinstance(v, float) else v) for k, v in res["bottom_line"].items() if k != "status"})
    if not quick:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(res, f, indent=2, sort_keys=True)
            f.write("\n")
        print("written", args.out)
    if FAILURES:
        print("FAILED:", len(FAILURES))
        sys.exit(1)
    print("all checks passed", f"({res['seconds_total']} s)")


if __name__ == "__main__":
    main()
