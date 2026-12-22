#!/usr/bin/env python3
"""Driver: multi-round active S-box lower bounds (byte DP, MILP, lemma) for V3 and V4 profiles, study seeds 0..9.
Output: JSON lines in OUT (one record per version, seed index, rounds, method)."""
import json
import os
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
OUT_DIR = os.environ.get("M06_OUT_DIR", os.path.join(HERE, "..", "..", "docs", "crypto", "data", "m06_multiround_out"))   # copy m06_multiround_python.jsonl to docs/crypto/data by hand; M06_MILP=1 re-enables the MILP jobs
OUT = OUT_DIR + "/m06_multiround_python.jsonl"
CAP = 6
NSEEDS = int(os.environ.get("M06_NSEEDS", "10"))
SCALE = float(os.environ.get("M06_TIME_SCALE", "1"))   # only for quick smoke tests; 1 = specified limits


def profile(version, i):
    import dcl_generator_v3_oracle as v3
    import dcl_generator_v4_oracle as v4
    seed = v3.study_seed(i)
    return seed, (v3.generate_v3(seed) if version == "V3" else v4.generate_v4(seed))


def rec(version, i, seed, R, method, status, lb, ub, sec, **extra):
    d = dict(version=version, index=i, seed_hex=seed.hex(), rounds=R, method=method, status=status,
             lower_bound=lb, upper_bound=ub, seconds=round(sec, 3))
    d.update(extra)
    return d


def job_byte_dp(args):
    version, i = args
    import m06_byte_support_oracle as bs
    seed, rounds = profile(version, i)
    out = []
    for R in range(2, 9):
        t = time.time()
        val, chain = bs.min_support_window(rounds, 0, R)
        out.append(rec(version, i, seed, R, "byte_dp", "EXACT_IN_MODEL", val, val, time.time() - t,
                       chain=[format(m, "04x") for m in chain]))
    return out


def job_lemma(args):
    version, i = args
    import dcl_diffusion_oracle as dd
    seed, rounds = profile(version, i)
    B, exact = {}, {}
    for L in (0, 2, 4, 6):
        t = time.time()
        cols = dd.round_linear_columns(rounds[L])
        b = dd.branch_exact_cols(cols, 16, 8, CAP)
        if isinstance(b, tuple):
            B[L], exact[L] = CAP + 1, False
        else:
            B[L], exact[L] = int(b), True
    out = []
    for R in range(2, 9):
        t = time.time()
        pairs = [2 * k for k in range(R // 2)]
        lb = sum(B[L] for L in pairs) + (R % 2)
        out.append(rec(version, i, seed, R, "lemma", "PROVEN_LOWER_BOUND", lb, None, time.time() - t,
                       branch_numbers={str(L): B[L] for L in pairs}, branch_exact={str(L): exact[L] for L in pairs}))
    return out


def job_milp(args):
    version, i, R, limit, cuts = args
    import dcl_diffusion_oracle as dd
    import m06_milp_bounds as mb
    seed, rounds = profile(version, i)
    layers = [dd.round_linear_columns(rounds[r]) for r in range(R - 1)]
    bc = None
    if cuts:
        # valid cuts: sum t[r] + sum t[r+1] >= exact branch number of L_r (capped: a non-exact result gives CAP+1)
        bc = {}
        for r in range(R - 1):
            b = dd.branch_exact_cols(layers[r], 16, 8, CAP)
            bc[r] = CAP + 1 if isinstance(b, tuple) else int(b)
    res = mb.solve_milp(layers, R, 16, 8, time_limit=limit * SCALE, branch_cuts=bc)
    return [rec(version, i, seed, R, "milp_cuts" if cuts else "milp", res["status"], res["lower_bound"], res["upper_bound"], res["seconds"],
                time_limit=limit * SCALE, dual_bound=res["dual_bound"])]


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    t0 = time.time()
    jobs = []
    for version in ("V3", "V4"):
        for i in range(NSEEDS):
            jobs.append((job_lemma, (version, i)))
            if version == "V4":
                jobs.append((job_byte_dp, (version, i)))
    milp_jobs = []
    for version in (("V3", "V4") if os.environ.get("M06_MILP", "0") == "1" else ()):
        for i in range(NSEEDS):
            milp_jobs.append((version, i, 2, 600, None))
            milp_jobs.append((version, i, 3, 600, None))
            if i < 3:
                milp_jobs.append((version, i, 4, 900, None))
            if i < 2:
                milp_jobs.append((version, i, 8, 300, None))
    # longest first for load balance
    if os.environ.get("M06_MILP", "0") == "1" and os.environ.get("M06_CUTS", "1") == "1":
        # supplementary runs with mathematically valid branch-number cuts (separate method name "milp_cuts")
        for version in ("V3", "V4"):
            for i in range(NSEEDS):
                milp_jobs.append((version, i, 2, 60, True))
                if i < 3:
                    milp_jobs.append((version, i, 3, 300, True))
                    milp_jobs.append((version, i, 4, 300, True))
    milp_jobs.sort(key=lambda j: -j[3])
    records = []
    with Pool(6) as pool:
        futs = [pool.apply_async(f, (a,)) for f, a in jobs] + [pool.apply_async(job_milp, (a,)) for a in milp_jobs]
        for k, f in enumerate(futs):
            r = f.get()
            records += r
            for x in r:
                if x["method"].startswith("milp"):
                    print(x["method"], x["version"], x["index"], x["rounds"], x["status"], x["lower_bound"], x["upper_bound"],
                          x["seconds"], flush=True)
    order = {"byte_dp": 0, "lemma": 1, "milp": 2, "milp_cuts": 3}
    records.sort(key=lambda d: (d["version"], d["index"], d["rounds"], order[d["method"]]))
    with open(OUT, "w") as fh:
        for d in records:
            fh.write(json.dumps(d, sort_keys=True) + "\n")
    print("done", len(records), "records, wall", round(time.time() - t0, 1), "s")


if __name__ == "__main__":
    main()
