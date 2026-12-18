#!/usr/bin/env python3
"""Optional optimized S-box analysis (NumPy) used to cross-check the C# analyzer over the full M03 study.

Usage: python -I dcl_sbox_analysis_numpy.py <out-dir>
Writes <out-dir>/py_sbox_metrics_{v1,v2}.csv (seed_index,round,delta,nl,degree,fixed_points,table_sha256) and
<out-dir>/py_distributions.json. Needs NumPy; all metrics are exact integers. It reuses only the two Python oracles, never C# output.
Definitions: W[a,b] = sum_x (-1)^(a.x ^ b.S(x)); NL = 128 - max_{b!=0,a}|W|/2; delta = max_{a!=0,b} #{x: S(x^a)^S(x)=b};
degree = max over b!=0 of the algebraic degree of x -> b.S(x) (Moebius transform).
"""
import hashlib, json, os, sys
from collections import Counter
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_generator_v1_oracle as v1
import dcl_generator_v2_oracle as v2

X = np.arange(256)
PAR = np.array([bin(i).count("1") & 1 for i in range(256)], dtype=np.int64)
H = 1 - 2 * PAR[np.bitwise_and.outer(X, X)]            # H[a,x] = (-1)^(a.x)
POP = np.array([bin(i).count("1") for i in range(256)])


def metrics(sb):
    s = np.array(sb)
    w = H @ H[:, s].T                                   # W[a,b]
    nl = 128 - int(np.abs(w[:, 1:]).max()) // 2
    d = s[X[None, :] ^ X[:, None]] ^ s[None, :]         # d[a,x] = S(x^a)^S(x)
    ddt = np.zeros((256, 256), dtype=np.int64)
    np.add.at(ddt, (np.repeat(X, 256), d.ravel()), 1)
    delta = int(ddt[1:].max())
    comp = (1 - H[:, s]) // 2                           # comp[b,x] = b.S(x)
    a = comp.copy()
    h = 1
    while h < 256:
        a = a.reshape(256, -1, 2 * h)
        a[:, :, h:] ^= a[:, :, :h]
        a = a.reshape(256, 256)
        h *= 2
    degs = np.where(a[1:] == 1, POP[None, :], 0).max(axis=1)
    return delta, nl, int(degs.max()), int((s == X).sum())


def main(out):
    os.makedirs(out, exist_ok=True)
    dist = {}
    for name, gen in (("v1", lambda sd: [next(p for t, p in r if t == 1) for r in v1.generate(sd)[0]]),
                      ("v2", lambda sd: v2.generate_v2(sd)[1])):
        rows, dd, nl, dg, fp, distinct = [], Counter(), Counter(), Counter(), Counter(), set()
        for i in range(1000):
            for r, t in enumerate(gen(v2.study_seed(i))):
                m = metrics(t)
                rows.append(f"{i},{r},{m[0]},{m[1]},{m[2]},{m[3]},{hashlib.sha256(bytes(t)).hexdigest()}")
                dd[m[0]] += 1; nl[m[1]] += 1; dg[m[2]] += 1; fp[m[3]] += 1; distinct.add(bytes(t))
        with open(os.path.join(out, f"py_sbox_metrics_{name}.csv"), "w", newline="\n") as f:
            f.write("seed_index,round,delta,nl,degree,fixed_points,table_sha256\n" + "\n".join(rows) + "\n")
        dist[name] = {"delta": dict(sorted(dd.items())), "nl": dict(sorted(nl.items())), "degree": dict(sorted(dg.items())),
                      "fixed_points": dict(sorted(fp.items())), "distinct_tables": len(distinct)}
    ident = list(range(256)); sw = list(range(256)); sw[0], sw[1] = 1, 0
    dist["controls"] = {k: dict(zip(("delta", "nl", "degree", "fixed_points"), metrics(t)))
                        for k, t in (("aes", v2.AES), ("identity", ident), ("identity_swap_0_1", sw))}
    with open(os.path.join(out, "py_distributions.json"), "w", newline="\n") as f:
        json.dump(dist, f, indent=1)
    print(json.dumps(dist, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
