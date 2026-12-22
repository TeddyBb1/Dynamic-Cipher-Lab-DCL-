#!/usr/bin/env python3
"""M06 Python profile/matrix tables for generators V1..V4 (standard library only, deterministic, no timestamps).

Usage: python -I m06_python_profiles.py <output-dir> [procs]
Writes m06_py_profiles.csv and m06_py_matrices.csv.
"""
import csv
import hashlib
import os
import struct
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import m05_python_experiments as m05  # noqa: E402
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_generator_v4_oracle as v4  # noqa: E402

STUDIES = (("study", 1000), ("holdout_m04", 128), ("holdout_m05", 128), ("holdout_m06", 128))


def holdout_m06_seed(i):
    return hashlib.sha256(b"DCL-M06-holdout-v1" + struct.pack(">I", i)).digest()


def seed_of(study, i):
    if study == "holdout_m06":
        return holdout_m06_seed(i)
    return m05.seed_of(study, i)


def make_profile(version, seed):
    if version == 4:
        rounds = v4.generate_v4(seed)
        return rounds, v4.serialize(seed, rounds)
    return m05.make_profile(version, seed)


def work(task):
    version, study, i = task
    seed = seed_of(study, i)
    rounds, data = make_profile(version, seed)
    assert len(data) == 2505
    prof = [version, study, i, seed.hex(), hashlib.sha256(data).hexdigest(), v3.order_signature(rounds)]
    mats = []
    for r, rd in enumerate(rounds):
        mat = next(p for t, p in rd if t == 4)
        mds, bd, bl = m05.matrix_metrics(list(mat))
        mats.append([version, study, i, r, bytes(mat).hex(), int(mds), bd, bl])
    return prof, mats


def main(outdir, procs=None):
    os.makedirs(outdir, exist_ok=True)
    tasks = [(v, s, i) for v in (1, 2, 3, 4) for s, n in STUDIES for i in range(n)]
    with Pool(procs) as pool:
        results = pool.map(work, tasks, chunksize=40)
    with open(os.path.join(outdir, "m06_py_profiles.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["version", "study", "index", "seed", "fingerprint", "order_signature"])
        for prof, _ in results:
            w.writerow(prof)
    with open(os.path.join(outdir, "m06_py_matrices.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["version", "study", "index", "round", "matrix_hex", "mds", "b_diff", "b_linear"])
        for _, mats in results:
            w.writerows(mats)
    return len(tasks)


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        sys.exit(2)
    t = time.time()
    n = main(a[0], int(a[1]) if len(a) > 1 else None)
    print(f"wrote {n} profiles ({8 * n} matrices) in {time.time() - t:.1f} s")
