#!/usr/bin/env python3
"""Regression test for the byte-support DP: compares min_support with a naive enumeration (no profile tables) on real V4 windows with NON-identity
output permutations. A first version of the DP used pb instead of pb^-1 and passed the AES self-test (pb = identity); this test would have failed it."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m06_windows as W, dcl_generator_v4_oracle as v4, m06_byte_support_oracle as bs

pc = lambda x: bin(x).count("1")
OPTS = {0: [0]}
for n in range(1, 16):
    OPTS[n] = [j for j in range(1, 16) if pc(j) >= 5 - pc(n)]


def succ(layer, m, budget):
    pa, pb = layer
    y = sum(((m >> pa[i]) & 1) << i for i in range(16))
    cols = [OPTS[(y >> 4 * c) & 15] for c in range(4)]
    for a in cols[0]:
        if pc(a) > budget: continue
        for b in cols[1]:
            if pc(a) + pc(b) > budget: continue
            for c in cols[2]:
                if pc(a) + pc(b) + pc(c) > budget: continue
                for d in cols[3]:
                    n = a | b << 4 | c << 8 | d << 12
                    if pc(n) <= budget:
                        yield sum(((n >> pb[i]) & 1) << i for i in range(16))


def naive(layers, cap):
    best = [10 ** 9]
    def rec(m, k, cost):
        if k == len(layers):
            best[0] = min(best[0], cost); return
        for z in succ(layers[k], m, min(best[0] - 1, cap) - cost):
            rec(z, k + 1, cost + pc(z))
    for m in range(1, 1 << 16):
        if pc(m) <= cap:
            rec(m, 0, pc(m))
    return best[0]


def main():
    cases = [("holdout_m06", 2, 4), ("study", 4, 0), ("holdout_m06", 5, 1), ("study", 0, 2)]
    for ds, i, s in cases:
        lay = [bs.layer_from_round(r) for r in v4.generate_v4(W.seed_of(ds, i))]
        win = lay[s:s + 2]
        assert any(l[1] != list(range(16)) for l in win), "case must use a non-identity pb"
        got, ref = bs.min_support(win, 3)[0], naive(win, 9)
        assert got == ref, (ds, i, s, got, ref)
    print("OK", len(cases), "windows: DP equals naive enumeration")


if __name__ == "__main__":
    main()
