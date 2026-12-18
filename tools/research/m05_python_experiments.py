#!/usr/bin/env python3
"""M05 Python experiments (standard library only, deterministic output, no timestamps).

Usage: python -I m05_python_experiments.py <output-dir> [K=4] [T=5] [procs]
Writes m05_py_profiles.csv, m05_py_matrices.csv, m05_py_distributions.json, m05_py_sbox_v3.csv, m05_py_wholeround.csv.
"""
import csv
import hashlib
import json
import os
import sys
import time
from collections import Counter
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dcl_generator_v1_oracle as v1  # noqa: E402
import dcl_generator_v2_oracle as v2  # noqa: E402
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_diffusion_oracle as dd  # noqa: E402

STUDIES = (("study", 1000, v3.study_seed), ("holdout_m04", 128, v3.holdout_m04_seed), ("holdout_m05", 128, v3.holdout_m05_seed))


def make_profile(version, seed):
    if version == 1:
        rounds, _ = v1.generate(seed)
        return rounds, v1.serialize(seed, rounds)
    if version == 2:
        rounds, _, _ = v2.generate_v2(seed)
        return rounds, v2.serialize(seed, rounds, 2)
    rounds = v3.generate_v3(seed)
    return rounds, v3.serialize(seed, rounds, 3)


def seed_of(study, i):
    return {"study": v3.study_seed, "holdout_m04": v3.holdout_m04_seed, "holdout_m05": v3.holdout_m05_seed}[study](i)


_cache = {}


def matrix_metrics(mat):
    key = tuple(mat)
    r = _cache.get(key)
    if r is None:
        r = (dd.is_mds_minors(mat), dd.branch_diff(mat), dd.branch_linear(mat))
        _cache[key] = r
    return r


def work_profile(task):
    version, study, i = task
    seed = seed_of(study, i)
    rounds, data = make_profile(version, seed)
    assert len(data) == 2505
    prof = [version, study, i, seed.hex(), hashlib.sha256(data).hexdigest(), v3.order_signature(rounds)]
    mats = []
    for r, rd in enumerate(rounds):
        mat = next(p for t, p in rd if t == 4)
        mds, bd, bl = matrix_metrics(list(mat))
        mats.append([version, study, i, r, bytes(mat).hex(), int(mds), bd, bl])
    if version == 3 and i < 6:  # cross-check method (c) on a few profiles
        for r, rd in enumerate(rounds):
            mat = list(next(p for t, p in rd if t == 4))
            assert dd.branch_diff_c(mat) == mats[r][6] and dd.branch_linear_c(mat) == mats[r][7]
    return prof, mats


def work_sbox(i):
    seed = v3.study_seed(i)
    rounds = v3.generate_v3(seed)
    out = []
    for r, rd in enumerate(rounds):
        tab = next(p for t, p in rd if t == 1)
        m = v2.metrics(tab)
        out.append([i, r, int(m["bijective"]), m["delta"], m["nl"], m["degree"], hashlib.sha256(bytes(tab)).hexdigest()])
    return out


def work_wholeround(task):
    version, i, r, T = task
    rounds, _ = make_profile(version, v3.study_seed(i))
    res = dd.wholeround_analysis(rounds[r], T)
    rows = []
    for d in ("diff", "lin"):
        x = res[d]
        ex = x["exact"]
        exs = f">={ex[1]}" if isinstance(ex, tuple) else str(ex)
        rows.append([version, i, r, d, int(x["invertible"]), ";".join(map(str, x["single"])), f"{x['density']:.6f}", exs, T])
    return rows


def main(outdir, K=4, T=5, procs=None):
    os.makedirs(outdir, exist_ok=True)
    timings = {}
    pool = Pool(procs)
    t0 = time.time()
    tasks = [(v, s, i) for v in (1, 2, 3) for s, n, _ in STUDIES for i in range(n)]
    results = pool.map(work_profile, tasks, chunksize=40)
    with open(os.path.join(outdir, "m05_py_profiles.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["version", "study", "index", "seed", "fingerprint", "order_signature"])
        for prof, _ in results:
            w.writerow(prof)
    with open(os.path.join(outdir, "m05_py_matrices.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["version", "study", "index", "round", "matrix_hex", "mds", "b_diff", "b_linear"])
        for _, mats in results:
            w.writerows(mats)
    dist = {}
    for (v, s, i), (_, mats) in zip(tasks, results):
        if v != 3 and s != "study":
            continue
        e = dist.setdefault(f"v{v}", {}).setdefault(s, {"b_diff": Counter(), "b_linear": Counter(), "mds": 0, "matrices": 0})
        for m in mats:
            e["b_diff"][m[6]] += 1
            e["b_linear"][m[7]] += 1
            e["mds"] += m[5]
            e["matrices"] += 1
    for v in dist.values():
        for e in v.values():
            e["b_diff"] = {str(k): c for k, c in sorted(e["b_diff"].items())}
            e["b_linear"] = {str(k): c for k, c in sorted(e["b_linear"].items())}
    with open(os.path.join(outdir, "m05_py_distributions.json"), "w") as f:
        json.dump(dist, f, indent=1, sort_keys=True)
        f.write("\n")
    timings["profiles_matrices"] = time.time() - t0

    t0 = time.time()
    srows = pool.map(work_sbox, range(1000), chunksize=5)
    with open(os.path.join(outdir, "m05_py_sbox_v3.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["index", "round", "bijective", "delta", "nonlinearity", "degree", "table_sha256"])
        for rows in srows:
            w.writerows(rows)
    timings["sbox_v3"] = time.time() - t0

    t0 = time.time()
    wtasks = [(v, i, r, T) for v in (1, 2, 3) for i in range(K) for r in range(8)]
    wrows = pool.map(work_wholeround, wtasks, chunksize=1)
    with open(os.path.join(outdir, "m05_py_wholeround.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["version", "index", "round", "direction", "invertible", "single_byte_min_per_input_byte",
                    "byte_dep_density", "exact_branch", "cap"])
        for rows in wrows:
            w.writerows(rows)
    timings["wholeround"] = time.time() - t0
    pool.close()
    return dist, timings


# ------------------------------------------------------------------ expectations (test assertions only)
def assert_expected_distributions(outdir):
    d = json.load(open(os.path.join(outdir, "m05_py_distributions.json")))
    expected = {"v1": {"3": 7, "4": 1860, "5": 6133}, "v2": {"3": 6, "4": 1865, "5": 6129}, "v3": {"5": 8000}}
    for v, exp in expected.items():
        assert d[v]["study"]["b_diff"] == exp, (v, d[v]["study"]["b_diff"])
        if v == "v3":
            assert d[v]["study"]["b_linear"] == exp, (v, "linear")
        else:
            assert sum(d[v]["study"]["b_linear"].values()) == 8000, (v, "linear total")
    for s in ("study", "holdout_m04", "holdout_m05"):
        n = d["v3"][s]["matrices"]
        assert d["v3"][s]["b_diff"] == {"5": n} and d["v3"][s]["b_linear"] == {"5": n} and d["v3"][s]["mds"] == n, s
    srows = list(csv.DictReader(open(os.path.join(outdir, "m05_py_sbox_v3.csv"))))
    assert len(srows) == 8000 and all(r["bijective"] == "1" and r["delta"] == "4" and r["nonlinearity"] == "112"
                                      and r["degree"] == "7" for r in srows)
    print("expected distributions and S-box invariants: OK")


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        sys.exit(2)
    v3.selftest()
    dd.selftest()
    K = int(a[1]) if len(a) > 1 else 4
    T = int(a[2]) if len(a) > 2 else 5
    procs = int(a[3]) if len(a) > 3 else None
    t = time.time()
    dist, timings = main(a[0], K, T, procs)
    print(json.dumps(dist, indent=1, sort_keys=True))
    assert_expected_distributions(a[0])
    print("timings (s):", {k: round(v, 1) for k, v in timings.items()}, "total", round(time.time() - t, 1))
