#!/usr/bin/env python3
"""Bit-level MILP for the support model (scipy.optimize.milp / HiGHS), with toy validation.

Variables: t[r][b] byte active, u[r][p] difference bit entering the S layer, v[r][p] bit after the S layer,
integer slack k[r][o] with  sum_p L_r[o][p] v[r][p] - u[r+1][o] - 2 k[r][o] = 0.
Objective: min sum t. Constraint: sum t[1] >= 1. The model ignores the S-box DDT, so its optimum is a proven
lower bound on the number of active S-boxes of any real trail (and EXACT only within the model).
Optional valid cuts (`cuts`): t-sum of rounds r and r+1 >= branch number of L_r (given as an integer).
"""
import os
import sys
import time
import random
import numpy as np
from scipy.optimize import milp, LinearConstraint, Bounds
from scipy.sparse import coo_matrix

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

EXACT, LOWER, UNKNOWN, INFEAS = "EXACT_IN_MODEL", "LOWER_BOUND_ONLY", "UNKNOWN", "INFEASIBLE"


def layer_rows(cols, nbits):
    """cols[p] = image of basis vector p (bit i = L[i][p]) -> rows[o] = list of p with L[o][p] = 1."""
    rows = [[] for _ in range(nbits)]
    for p, c in enumerate(cols):
        for o in range(nbits):
            if (c >> o) & 1:
                rows[o].append(p)
    return rows


def solve_milp(layers_cols, R, n=16, w=8, time_limit=600.0, branch_cuts=None, threads=None):
    """layers_cols: list of R-1 layers (column lists). Returns dict(status, lower_bound, upper_bound, seconds)."""
    nb = n * w
    assert len(layers_cols) >= R - 1
    rows = [layer_rows(layers_cols[r], nb) for r in range(R - 1)]
    # variable indexing
    nv = 0
    T = {}
    U = {}
    V = {}
    K = {}
    for r in range(R):
        T[r] = nv; nv += n
    for r in range(R):
        U[r] = nv; nv += nb
    for r in range(R - 1):
        V[r] = nv; nv += nb
    for r in range(R - 1):
        K[r] = nv; nv += nb
    ri, ci, vals, lo, hi = [], [], [], [], []
    nrow = 0

    def add(entries, l, h):
        nonlocal nrow
        for c, v in entries:
            ri.append(nrow); ci.append(c); vals.append(v)
        lo.append(l); hi.append(h)
        nrow += 1

    def link(base, tb):
        for b in range(n):
            bits = [base + w * b + k for k in range(w)]
            for x in bits:
                add([(x, 1), (tb + b, -1)], -np.inf, 0)          # bit <= t
            add([(tb + b, 1)] + [(x, -1) for x in bits], -np.inf, 0)  # t <= sum bits
    for r in range(R):
        link(U[r], T[r])
    for r in range(R - 1):
        link(V[r], T[r])
    for r in range(R - 1):
        for o in range(nb):
            add([(V[r] + p, 1) for p in rows[r][o]] + [(U[r + 1] + o, -1), (K[r] + o, -2)], 0, 0)
    add([(T[0] + b, 1) for b in range(n)], 1, np.inf)
    if branch_cuts:
        # valid: u_1 != 0 and every L_r, S layer bijective => every u_r != 0, hence sum t[r] >= 1
        for r in range(1, R):
            add([(T[r] + b, 1) for b in range(n)], 1, np.inf)
        for r, B in branch_cuts.items():   # sum t[r] + sum t[r+1] >= B  (valid: B = exact branch number of L_r)
            add([(T[r] + b, 1) for b in range(n)] + [(T[r + 1] + b, 1) for b in range(n)], B, np.inf)
    A = coo_matrix((vals, (ri, ci)), shape=(nrow, nv)).tocsr()
    cons = LinearConstraint(A, np.array(lo), np.array(hi))
    c = np.zeros(nv); c[T[0]:T[0] + n] = 1
    for r in range(R):
        c[T[r]:T[r] + n] = 1
    ub = np.ones(nv)
    for r in range(R - 1):
        for o in range(nb):
            ub[K[r] + o] = len(rows[r][o]) // 2
    t0 = time.time()
    opts = {"time_limit": float(time_limit), "disp": False}
    res = milp(c, constraints=cons, integrality=np.ones(nv), bounds=Bounds(np.zeros(nv), ub), options=opts)
    dt = time.time() - t0
    dual = getattr(res, "mip_dual_bound", None)
    inc = res.fun if res.x is not None else None
    if res.status == 0:
        st, lb, ubv = EXACT, int(round(res.fun)), int(round(res.fun))
    elif res.status == 2:
        st, lb, ubv = INFEAS, None, None
    elif res.status == 1 and dual is not None and np.isfinite(dual) and dual > 0:
        st = LOWER
        lb = int(np.ceil(dual - 1e-6))   # integer objective: round the proven dual bound up
        ubv = int(round(inc)) if inc is not None else None
    else:
        st, lb, ubv = UNKNOWN, None, int(round(inc)) if inc is not None else None
    return dict(status=st, lower_bound=lb, upper_bound=ubv, seconds=dt, highs_status=int(res.status),
                dual_bound=None if dual is None else float(dual))


# ------------------------------------------------------------------ toy cipher
def random_invertible_cols(rng, nbits):
    while True:
        cols = [rng.getrandbits(nbits) for _ in range(nbits)]
        basis = {}
        ok = True
        for v in cols:
            x = v
            while x:
                h = x.bit_length() - 1
                if h in basis:
                    x ^= basis[h]
                else:
                    basis[h] = x
                    break
            if x == 0:
                ok = False
                break
        if ok:
            return cols


def apply_cols(cols, x):
    y = 0
    p = 0
    while x:
        if x & 1:
            y ^= cols[p]
        x >>= 1
        p += 1
    return y


def brute_force_toy(layers_cols, R, n=4, w=4):
    """Exact support-model minimum by enumeration: per support S the image set T_S = {L v : supp v = S}."""
    nb = n * w
    full = 1 << nb
    bm = (1 << w) - 1

    def supp(x):
        return sum(1 << b for b in range(n) if (x >> (w * b)) & bm)
    pop = [bin(i).count("1") for i in range(1 << n)]
    sup_all = [supp(x) for x in range(full)]
    members = {}
    for x in range(1, full):
        members.setdefault(sup_all[x], []).append(x)
    INF = 10 ** 9
    F = [INF] * full
    for x in range(1, full):
        F[x] = pop[sup_all[x]]
    for r in range(R - 1):
        G = {S: min(F[x] for x in xs) for S, xs in members.items()}
        Fn = [INF] * full
        for S, xs in members.items():
            g = G[S]
            if g >= INF:
                continue
            for v in xs:
                y = apply_cols(layers_cols[r], v)
                if y and g + pop[sup_all[y]] < Fn[y]:
                    Fn[y] = g + pop[sup_all[y]]
        F = Fn
    return min(F)


def toy_validation(n_inst=6, R=3, seed=2024):
    rng = random.Random(seed)
    out = []
    for i in range(n_inst):
        layers = [random_invertible_cols(rng, 16) for _ in range(R - 1)]
        bf = brute_force_toy(layers, R)
        m = solve_milp(layers, R, n=4, w=4, time_limit=120)
        out.append((i, bf, m["status"], m["lower_bound"]))
    return out


if __name__ == "__main__":
    ok = True
    for i, bf, st, lb in toy_validation():
        print("toy", i, "bruteforce", bf, "milp", st, lb, "MATCH" if (st == EXACT and bf == lb) else "MISMATCH")
        ok &= (st == EXACT and bf == lb)
    print("ALL MATCH" if ok else "FAILED")
