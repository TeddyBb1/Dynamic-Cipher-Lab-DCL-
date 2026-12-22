#!/usr/bin/env python3
"""M06: exact byte-support-model minimum number of active S-boxes for EVERY window of R consecutive rounds (R = 2..8, every start)
of V4 profiles, in the differential direction and in the linear direction (dual layers in reverse order).
The value is a PROVEN LOWER BOUND for any real difference/linear trail of that window (necessary MDS condition only; S-box tables ignored),
it is not a probability and need not be attained by a real characteristic.
Output: CSV (version,dataset,index,direction,start,rounds,minimum,chain) in OUT.
Usage: python m06_windows.py OUT.csv [study_count] [holdout_m06_count]
"""
import csv
import hashlib
import os
import struct
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

SEEDS = {"study": b"DCL-M03-study-v1", "holdout_m06": b"DCL-M06-holdout-v1"}


def seed_of(dataset, i):
    return hashlib.sha256(SEEDS[dataset] + struct.pack(">I", i)).digest()


def inv(p):
    q = [0] * 16
    for i, x in enumerate(p):
        q[x] = i
    return q


def dual(layer):
    pa, pb = layer
    return (inv(pb), inv(pa))


def job(args):
    dataset, i = args
    import dcl_generator_v4_oracle as v4
    import m06_byte_support_oracle as bs
    rounds = v4.generate_v4(seed_of(dataset, i))
    layers = [bs.layer_from_round(r) for r in rounds]
    rows = []
    for R in range(2, 9):
        for s in range(0, 8 - R + 1):
            win = layers[s:s + R - 1]
            v, ch = bs.min_support(win, R)
            rows.append(("4", dataset, i, "diff", s, R, v, "-".join(format(m, "04x") for m in ch)))
            dl = [dual(l) for l in reversed(win)]
            v, ch = bs.min_support(dl, R)
            rows.append(("4", dataset, i, "lin", s, R, v, "-".join(format(m, "04x") for m in ch)))
    return rows


if __name__ == "__main__":
    out = sys.argv[1]
    ns = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    nh = int(sys.argv[3]) if len(sys.argv) > 3 else 16
    jobs = [("study", i) for i in range(ns)] + [("holdout_m06", i) for i in range(nh)]
    with Pool(6) as pool:
        res = pool.map(job, jobs, chunksize=1)
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["version", "dataset", "index", "direction", "start", "rounds", "minimum", "chain"])
        for rows in res:
            w.writerows(rows)
    print("rows", sum(len(r) for r in res))
