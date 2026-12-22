#!/usr/bin/env python3
"""Byte-level dynamic program for the support model of byte-aligned DCL-128 profiles (V4).

Layer = pb . MIX . pa (byte permutations out[i] = in[q[i]], column-wise MDS MIX). State = 16-bit mask of the active
bytes entering the S layer. Min of sum |I_r| over r = 1..R with I_1 != 0, using layers s..s+R-2.
Sound lower bound for the number of active S-boxes (support model, no DDT). Requires MIX to be MDS per column
(checked by `layer_from_round` for the Cauchy matrix).
"""
import os
import sys
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

POP = np.array([bin(i).count("1") for i in range(1 << 16)], dtype=np.int64)
M16 = 1 << 16


def compose(q1, q2):
    """Apply q1 first, then q2 (out[i] = in[q1[q2[i]]])."""
    return [q1[q2[i]] for i in range(16)]


def rot_perm(rot):
    """Byte permutation of word rotations by multiples of 8 bits (little-endian words)."""
    q = [0] * 16
    for w in range(4):
        if rot[w] % 8:
            raise ValueError("rotation not byte aligned")
        m = (rot[w] // 8) % 4
        for k in range(4):
            q[4 * w + k] = 4 * w + (k - m) % 4
    return q


def layer_from_round(rd, check_mds=True):
    """Layer (pa, pb) from a round descriptor [(5,[]),(1,sbox),(t,p) x3] of a V4 profile."""
    stages = [(t, p) for t, p in rd if t in (2, 3, 4)]
    idx = [i for i, (t, _) in enumerate(stages) if t == 4][0]
    if check_mds:
        import dcl_diffusion_oracle as dd
        m = stages[idx][1]
        if not dd.is_mds_minors(list(m)):
            raise ValueError("MIX matrix is not MDS")

    def perm_of(sts):
        q = list(range(16))
        for t, p in sts:
            q = compose(q, list(p) if t == 2 else rot_perm(p))
        return q
    return perm_of(stages[:idx]), perm_of(stages[idx + 1:])


def _permute_masks(q):
    """For all masks m: mask whose bit i = bit q[i] of m."""
    ms = np.arange(M16, dtype=np.int64)
    out = np.zeros(M16, dtype=np.int64)
    for i in range(16):
        out |= ((ms >> q[i]) & 1) << i
    return out


def _col_counts(masks):
    c = np.zeros(masks.shape, dtype=np.int64)
    for col in range(4):
        c = c * 5 + POP[(masks >> (4 * col)) & 15]
    return c  # profile index, base 5, column 0 most significant


_PROFILES = [(a, b, c, d) for a in range(5) for b in range(5) for c in range(5) for d in range(5)]


def _allowed_table():
    """For output weight profile w (index base 5) the list of input count profiles allowed."""
    tab = []
    for w in _PROFILES:
        rngs = [[0] if wi == 0 else range(5 - wi, 5) for wi in w]
        tab.append([((a * 5 + b) * 5 + c) * 5 + d for a in rngs[0] for b in rngs[1] for c in rngs[2] for d in rngs[3]])
    return tab


_ALLOWED = _allowed_table()
INF = np.int64(1 << 60)


def min_support(layers, R):
    """layers: list of (pa, pb) for rounds 0..R-2 of the window. Returns (min, chain of R masks)."""
    if R < 1 or len(layers) < R - 1:
        raise ValueError("need R-1 layers")
    ms = np.arange(M16, dtype=np.int64)
    F = np.where(ms == 0, INF, POP).astype(np.int64)
    preds = []
    for r in range(R - 1):
        pa, pb = layers[r]
        # u -> input of MIX: mask bit i = bit pa[i] of u?  out[i]=in[pa[i]] -> bit i of mixin = bit pa[i] of u
        mixin = _permute_masks(pa)  # indexed by u
        prof = _col_counts(mixin)
        # key = value * 2^16 + u  (ties resolved by smallest u)
        key = np.where(F >= INF, INF, F * M16 + ms)
        # u with F finite: contribute key to profile prof[u]
        h = np.full(625, INF, dtype=np.int64)
        np.minimum.at(h, prof, key)
        # for each output weight profile the best input profile
        H = np.full(625, INF, dtype=np.int64)
        for wi, allowed in enumerate(_ALLOWED):
            H[wi] = h[allowed].min()
        # output mask n (before pb) -> best predecessor key
        wprof = _col_counts(ms)
        bestkey = H[wprof]
        # next u'[i] = n[pb[i]]
        # u'[i] = n[pb[i]]  <=>  n bit j = u' bit pb^-1[j]   (fix M06: the inverse permutation is needed; AES has pb = identity and did not expose it)
        pbinv = [0] * 16
        for i_, x_ in enumerate(pb):
            pbinv[x_] = i_
        nxt_n = _permute_masks(pbinv)  # n for each u'
        k2 = bestkey[nxt_n]
        Fn = np.where((k2 >= INF) | (ms == 0), INF, (k2 >> 16) + POP)
        pred = np.where(Fn >= INF, -1, k2 & (M16 - 1))
        preds.append(pred)
        F = Fn
    best = int(F.argmin())
    val = int(F[best])
    chain = [best]
    for pred in reversed(preds):
        chain.append(int(pred[chain[-1]]))
    chain.reverse()
    return val, chain


def min_support_window(rounds, start, R):
    layers = [layer_from_round(rounds[start + i]) for i in range(R - 1)]
    return min_support(layers, R)


def _selftest():
    sr = [0] * 16
    for c in range(4):
        for r in range(4):
            sr[4 * c + r] = 4 * ((c + r) % 4) + r
    ident = list(range(16))
    layer = (sr, ident)
    got = [min_support([layer] * (R - 1), R)[0] for R in range(1, 5)]
    assert got == [1, 5, 9, 25], got
    return got


if __name__ == "__main__":
    print("AES self-test R=1..4:", _selftest())
