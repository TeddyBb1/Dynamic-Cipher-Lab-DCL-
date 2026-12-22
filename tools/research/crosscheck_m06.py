#!/usr/bin/env python3
"""Strict cross-check of the C# M06 comparison output against the independent Python oracles (standard library only).

Usage: python -I crosscheck_m06.py <data-dir> [--procs N=6] [--cache FILE] [--max-seconds S]

Files checked: m06_profiles.csv, m06_layers.csv, m06_comparison_summary.json (written by M06ExperimentTests.cs).
NOTHING is read from those files to build the expectation. For every (version 1..4, dataset, index) the Python oracles (dcl_generator_v1..v4_oracle,
dcl_diffusion_oracle, dcl_generator_v2_oracle.metrics) regenerate the profile and recompute:
  profiles : seed, SHA-256 fingerprint of the 2,505-byte serialisation, profile_bytes, sboxes_ok_of_8 (bijective, delta 4, NL 112, degree 7),
             mds_matrices_of_8, order_signature, bytes_consumed and blocks (instrumented oracle byte streams);
  layers   : the 16-byte MixColumns matrix, MDS flag, matrix B_diff/B_lin (minors / support-rank oracles), whole-round exact byte-weight branch numbers
             of the 128-bit linear layer, differential (L) and linear (L transposed), cap 5 (value and exact flag), nonaligned rotations (rotation bytes % 8 != 0);
  summary  : every count and distribution of m06_comparison_summary.json, re-aggregated from the Python rows.
Key sets and row counts come from the experiment DESIGN (versions x datasets x indices x rounds), never from the data. Every Python row is looked up in the
data and every data row is looked up in the Python expectation; missing, surplus, duplicate keys, wrong columns, empty/extra fields and malformed numbers fail.

Columns NOT recomputed, and why:
  generate_micros (profiles CSV) and mean_generate_micros (JSON) are wall-clock timings: only checked to be present and a positive number.
  roundtrip_ok / roundtrip_failures: C#-side Serialize/Deserialize equality, no Python counterpart; checked against the design invariant (1 / 0). The Python
  side proves the serialisation is deterministic (the fingerprint is of the Python serialisation) and 2,505 bytes long.
Exit code 1 on any mismatch; exit code 3 when --max-seconds stopped the oracle recomputation before it finished (progress is kept in --cache).
"""
import csv
import hashlib
import json
import math
import os
import pickle
import sys
import time
from collections import Counter
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

VERSIONS = (1, 2, 3, 4)
DATASETS = (("study", 1000), ("holdout_m04", 128), ("holdout_m05", 128), ("holdout_m06", 128))
ROUNDS = 8
PROFILES_COLUMNS = ["version", "dataset", "index", "seed", "fingerprint", "profile_bytes", "roundtrip_ok", "sboxes_ok_of_8", "mds_matrices_of_8",
                    "order_signature", "bytes_consumed", "blocks", "generate_micros"]
LAYERS_COLUMNS = ["version", "dataset", "index", "round", "matrix", "mds", "matrix_b_diff", "matrix_b_lin", "layer_b_diff", "layer_diff_exact",
                  "layer_b_lin", "layer_lin_exact", "nonaligned_rotations"]
SUMMARY_FIELDS = ["distinct_fingerprints", "distinct_matrices", "distinct_order_signatures", "layer_b_diff", "layer_b_lin", "layers", "layers_with_both_5",
                  "matrix_b_diff", "mds_matrices", "mean_bytes_consumed", "mean_generate_micros", "profile_bytes_distinct", "profiles", "roundtrip_failures",
                  "sboxes_ok"]
PROFILE_COMPARED = [c for c in PROFILES_COLUMNS if c not in ("version", "dataset", "index", "generate_micros")]
LAYER_COMPARED = [c for c in LAYERS_COLUMNS if c not in ("version", "dataset", "index", "round")]
CAP = 5


# ------------------------------------------------------------------ oracle recomputation
def _oracles():
    import dcl_generator_v1_oracle as v1
    import dcl_generator_v2_oracle as v2
    import dcl_generator_v3_oracle as v3
    import dcl_generator_v4_oracle as v4
    import dcl_diffusion_oracle as dd
    return v1, v2, v3, v4, dd


def seed_of(dataset, i):
    """Seed derivations as frozen in the experiment design (labels of M03, M04, M05, M06)."""
    import struct
    label = {"study": b"DCL-M03-study-v1", "holdout_m04": b"DCL-M04-holdout-v1", "holdout_m05": b"DCL-M05-holdout-v1", "holdout_m06": b"DCL-M06-holdout-v1"}[dataset]
    return hashlib.sha256(label + struct.pack(">I", i)).digest()


def _counting(base):
    class Counting(base):
        last = None

        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.bytes_taken = 0
            Counting.last = self

        def byte(self):
            self.bytes_taken += 1
            return super().byte()
    return Counting


def generate(version, seed):
    """Returns (rounds, serialized bytes, bytes_consumed, blocks, sbox tables) from the oracles."""
    v1, v2, v3, v4, _ = _oracles()
    if version == 4:
        holder = []

        def factory(sd):
            s = v4.Stream(sd)
            holder.append(s)
            return s
        rounds = v4.generate_v4(seed, factory)
        s = holder[0]
        return rounds, v4.serialize(seed, rounds), s.consumed, s.counter
    mod, ser = {1: (v1, lambda r: v1.serialize(seed, r)), 2: (v2, lambda r: v2.serialize(seed, r, 2)), 3: (v3, lambda r: v3.serialize(seed, r, 3))}[version]
    original = mod.Stream
    mod.Stream = _counting(original)
    try:
        if version == 1:
            rounds, _ = v1.generate(seed)
        elif version == 2:
            rounds, _, _ = v2.generate_v2(seed)
        else:
            rounds = v3.generate_v3(seed)
        s = mod.Stream.last
    finally:
        mod.Stream = original
    return rounds, ser(rounds), s.bytes_taken, s.counter


def work(task):
    """One (version, dataset, index) -> (key, expected profile row dict, [expected layer row dicts]) with all values as the CSV strings."""
    version, dataset, i = task
    v1, v2, v3, v4, dd = _oracles()
    seed = seed_of(dataset, i)
    rounds, data, consumed, blocks = generate(version, seed)
    assert len(data) == 2505
    sboxes_ok = mds_count = 0
    layers = []
    for r, rd in enumerate(rounds):
        table = next(p for t, p in rd if t == 1)
        m = v2.metrics(table)
        sboxes_ok += int(bool(m["bijective"]) and m["delta"] == 4 and m["nl"] == 112 and m["degree"] == 7)
        mat = list(next(p for t, p in rd if t == 4))
        mds = int(bool(dd.is_mds_minors(mat)))
        mds_count += mds
        cols = dd.round_linear_columns(rd)
        invertible = dd.is_invertible_gf2(cols)
        res = {}
        if invertible:
            for name, c in (("diff", cols), ("lin", dd.transpose_bits(cols, 128))):
                b = dd.branch_exact_cols(c, 16, 8, CAP)
                res[name] = (str(CAP + 1), "0") if isinstance(b, tuple) else (str(b), "1")
        else:
            res = {"diff": ("NOT_INVERTIBLE", "x"), "lin": ("NOT_INVERTIBLE", "x")}
        rot = next(p for t, p in rd if t == 3)
        layers.append({"version": str(version), "dataset": dataset, "index": str(i), "round": str(r), "matrix": bytes(mat).hex(), "mds": str(mds),
                       "matrix_b_diff": str(dd.branch_diff(mat)), "matrix_b_lin": str(dd.branch_linear(mat)),
                       "layer_b_diff": res["diff"][0], "layer_diff_exact": res["diff"][1], "layer_b_lin": res["lin"][0], "layer_lin_exact": res["lin"][1],
                       "nonaligned_rotations": str(sum(1 for x in rot if x % 8 != 0))})
    profile = {"version": str(version), "dataset": dataset, "index": str(i), "seed": seed.hex(), "fingerprint": hashlib.sha256(data).hexdigest(),
               "profile_bytes": str(len(data)), "roundtrip_ok": "1", "sboxes_ok_of_8": str(sboxes_ok), "mds_matrices_of_8": str(mds_count),
               "order_signature": v3.order_signature(rounds), "bytes_consumed": str(consumed), "blocks": str(blocks)}
    return task, profile, layers


def _source_digest():
    h = hashlib.sha256()
    for n in ("crosscheck_m06.py", "dcl_generator_v1_oracle.py", "dcl_generator_v2_oracle.py", "dcl_generator_v3_oracle.py", "dcl_generator_v4_oracle.py", "dcl_diffusion_oracle.py"):
        with open(os.path.join(HERE, n), "rb") as f:
            h.update(f.read())
    return h.hexdigest()


def all_tasks():
    return [(v, d, i) for v in VERSIONS for d, n in DATASETS for i in range(n)]


def compute_expected(procs=6, cache=None, max_seconds=None):
    """Recomputes the expectation with the oracles (multiprocessing, at most 6 processes). The optional cache only stores oracle output, keyed by the digest
    of the oracle sources, so it can never hide a data mismatch. Returns {task: (profile, layers)} or None if max_seconds ran out."""
    procs = max(1, min(6, procs))
    digest = _source_digest()
    done = {}
    if cache and os.path.exists(cache):
        with open(cache, "rb") as f:
            blob = pickle.load(f)
        if blob.get("digest") == digest:
            done = blob["done"]
    todo = [t for t in all_tasks() if t not in done]
    t0 = time.time()
    last_save = t0
    if todo:
        with Pool(procs) as pool:
            for n, (task, profile, layers) in enumerate(pool.imap_unordered(work, todo, chunksize=4), 1):
                done[task] = (profile, layers)
                now = time.time()
                if cache and now - last_save > 60:
                    _save(cache, digest, done)
                    last_save = now
                if max_seconds is not None and now - t0 > max_seconds:
                    pool.terminate()
                    if cache:
                        _save(cache, digest, done)
                    print(f"oracle recomputation paused: {len(done)}/{len(all_tasks())} tasks done", flush=True)
                    return None
        if cache:
            _save(cache, digest, done)
    return done


def _save(cache, digest, done):
    tmp = cache + ".tmp"
    with open(tmp, "wb") as f:
        pickle.dump({"digest": digest, "done": done}, f)
    os.replace(tmp, cache)


# ------------------------------------------------------------------ strict comparison
class Check:
    def __init__(self):
        self.bad = 0
        self.n = 0

    def __call__(self, cond, msg):
        self.n += 1
        if not cond:
            self.bad += 1
            if self.bad <= 40:
                print("MISMATCH", msg)


def load_csv(path, columns, key_fields, expected_keys, check):
    """Strict CSV load: file exists, exact columns, no empty/extra fields, unique keys, key set == expected_keys, row count == len(expected_keys)."""
    name = os.path.basename(path)
    if not os.path.exists(path):
        check(False, f"missing file {name}")
        return {}
    try:
        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            check(reader.fieldnames == columns, f"{name}: unexpected columns {reader.fieldnames}")
            rows = list(reader)
    except (csv.Error, UnicodeDecodeError) as e:
        check(False, f"{name}: unreadable ({e})")
        return {}
    table = {}
    for r in rows:
        ok = None not in r and all(v is not None and v != "" for v in r.values())
        check(ok, f"{name}: empty or extra field in row {r}")
        key = tuple(r.get(k) or "" for k in key_fields)
        check(key not in table, f"{name}: duplicate key {key}")
        table[key] = r
    keys = set(table)
    check(keys == expected_keys, f"{name}: key set differs (missing {len(expected_keys - keys)}, unexpected {len(keys - expected_keys)})")
    check(len(rows) == len(expected_keys), f"{name}: {len(rows)} rows, expected {len(expected_keys)}")
    return table


def positive_float(s):
    try:
        x = float(s)
    except (TypeError, ValueError):
        return False
    return math.isfinite(x) and x > 0


def expected_summary(done):
    """Re-aggregates the Python rows exactly like the C# summary (every group v{version}/{dataset})."""
    out = {}
    for v in VERSIONS:
        for d, n in DATASETS:
            profs = [done[(v, d, i)][0] for i in range(n)]
            lays = [x for i in range(n) for x in done[(v, d, i)][1]]
            srt = lambda c: {k: c[k] for k in sorted(c)}
            out[f"v{v}/{d}"] = {
                "profiles": len(profs), "layers": len(lays),
                "layer_b_diff": srt(Counter(x["layer_b_diff"] for x in lays)), "layer_b_lin": srt(Counter(x["layer_b_lin"] for x in lays)),
                "layers_with_both_5": sum(1 for x in lays if x["layer_b_diff"] == "5" and x["layer_b_lin"] == "5"),
                "matrix_b_diff": srt(Counter(x["matrix_b_diff"] for x in lays)),
                "mds_matrices": sum(1 for x in lays if x["mds"] == "1"),
                "distinct_matrices": len({x["matrix"] for x in lays}),
                "distinct_fingerprints": len({p["fingerprint"] for p in profs}),
                "distinct_order_signatures": len({p["order_signature"] for p in profs}),
                "roundtrip_failures": 0,
                "profile_bytes_distinct": sorted({p["profile_bytes"] for p in profs}),
                "sboxes_ok": sum(int(p["sboxes_ok_of_8"]) for p in profs),
                "mean_bytes_consumed": sum(int(p["bytes_consumed"]) for p in profs) / len(profs),
            }
    return out


def check_summary(path, done, c):
    name = os.path.basename(path)
    if not os.path.exists(path):
        c(False, f"missing file {name}")
        return 0
    try:
        with open(path) as f:
            actual = json.load(f)
    except (ValueError, UnicodeDecodeError) as e:
        c(False, f"{name}: not valid JSON ({e})")
        return 0
    exp = expected_summary(done)
    c(isinstance(actual, dict), f"{name}: top level is not an object")
    if not isinstance(actual, dict):
        return 0
    c(set(actual) == set(exp), f"{name}: group set differs (missing {sorted(set(exp) - set(actual))}, unexpected {sorted(set(actual) - set(exp))})")
    compared = 0
    for g, e in exp.items():
        a = actual.get(g)
        c(isinstance(a, dict), f"{name}: group {g} missing or not an object")
        if not isinstance(a, dict):
            continue
        c(sorted(a) == SUMMARY_FIELDS, f"{name}: {g} fields {sorted(a)} differ from the expected field list")
        for k, ev in e.items():
            av = a.get(k)
            compared += 1
            if k == "mean_bytes_consumed":
                c(isinstance(av, (int, float)) and not isinstance(av, bool) and abs(av - ev) <= 0.05 + 1e-9,
                  f"{name}: {g}.{k} = {av}, Python exact mean {ev:.4f} (C# rounds to 1 decimal)")
            else:
                c(av == ev and type(av) is type(ev) and (not isinstance(ev, dict) or all(type(x) is int for x in av.values())), f"{name}: {g}.{k} = {av!r}, Python {ev!r}")
        # timing: excluded from the value comparison, presence and positivity only
        compared += 1
        c(isinstance(a.get("mean_generate_micros"), (int, float)) and not isinstance(a.get("mean_generate_micros"), bool) and a["mean_generate_micros"] > 0,
          f"{name}: {g}.mean_generate_micros missing or not positive")
    return compared


def main(d, procs=6, cache=None, max_seconds=None, expected=None):
    c = Check()
    done = expected if expected is not None else compute_expected(procs, cache, max_seconds)
    if done is None:
        return 3
    tasks = all_tasks()
    c(set(done) == set(tasks) and len(done) == len(tasks), "oracle expectation does not cover the experiment design")
    p_keys = {(str(v), ds, str(i)) for v in VERSIONS for ds, n in DATASETS for i in range(n)}
    l_keys = {(str(v), ds, str(i), str(r)) for v in VERSIONS for ds, n in DATASETS for i in range(n) for r in range(ROUNDS)}
    profiles = load_csv(os.path.join(d, "m06_profiles.csv"), PROFILES_COLUMNS, ("version", "dataset", "index"), p_keys, c)
    layers = load_csv(os.path.join(d, "m06_layers.csv"), LAYERS_COLUMNS, ("version", "dataset", "index", "round"), l_keys, c)

    seen_p = seen_l = 0
    for (v, ds, i), (prof, lays) in done.items():
        row = profiles.get((str(v), ds, str(i)))
        c(row is not None, f"profile row missing for v{v} {ds} #{i}")
        if row is not None:
            seen_p += 1
            for col in PROFILE_COMPARED:
                c(row.get(col) == prof[col], f"profiles {col} v{v} {ds} #{i}: data {row.get(col)!r}, Python {prof[col]!r}")
            c(positive_float(row.get("generate_micros")), f"profiles generate_micros v{v} {ds} #{i} not a positive number (timing column, value not compared)")
        for lay in lays:
            key = (str(v), ds, str(i), lay["round"])
            row = layers.get(key)
            c(row is not None, f"layer row missing for {key}")
            if row is None:
                continue
            seen_l += 1
            for col in LAYER_COMPARED:
                c(row.get(col) == lay[col], f"layers {col} {key}: data {row.get(col)!r}, Python {lay[col]!r}")
    # the other direction: every data row must be an expected row (surplus rows)
    for key in profiles:
        c(key in p_keys, f"surplus profile row {key}")
    for key in layers:
        c(key in l_keys, f"surplus layer row {key}")
    n_sum = check_summary(os.path.join(d, "m06_comparison_summary.json"), done, c)

    total_p, total_l = len(p_keys), len(l_keys)
    c(seen_p == total_p, f"only {seen_p} of {total_p} profile rows were compared")
    c(seen_l == total_l, f"only {seen_l} of {total_l} layer rows were compared")
    print(f"profile rows compared: {seen_p}/{total_p} ({len(PROFILE_COMPARED)} deterministic fields + timing presence each); "
          f"layer rows compared: {seen_l}/{total_l} ({len(LAYER_COMPARED)} fields each); summary values compared: {n_sum}")
    print("excluded as non-deterministic: generate_micros (per row, presence/positivity only), mean_generate_micros (presence/positivity only); "
          "roundtrip_ok/roundtrip_failures checked against the design invariant only")
    print(f"comparisons: {c.n}, mismatches: {c.bad}")
    return 1 if c.bad else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(2)
    opts = {"--procs": 6, "--cache": None, "--max-seconds": None}
    i = 1
    while i < len(args):
        opts[args[i]] = args[i + 1]
        i += 2
    sys.exit(main(args[0], int(opts["--procs"]), opts["--cache"], float(opts["--max-seconds"]) if opts["--max-seconds"] else None))
