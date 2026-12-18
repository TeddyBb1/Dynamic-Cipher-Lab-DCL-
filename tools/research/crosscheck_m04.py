#!/usr/bin/env python3
"""Strict cross-check of the C# M04 experiment output against the independent Python oracles (standard library only).

Usage: python -I crosscheck_m04.py <data-dir>   (the oracle modules are imported from this script's directory)
Regenerates with the oracles the V1/V2 profile fingerprints for the 1,000 M03 seeds and the 128 holdout seeds and compares them, and the per-S-box metrics
and table digests in m04_py_sbox_metrics_v{1,2}.csv (made by dcl_sbox_analysis_numpy.py), with the C# CSV files. Exit code 1 on any mismatch.

M06 hardening (the first version used zip() and so ignored missing or surplus rows, and hid duplicates): exact column lists, no empty fields, unique
identifiers, key sets equal to the sets derived from the experiment design (versions x seeds x rounds), and every row of both sides compared by key.
"""
import csv, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_generator_v1_oracle as v1
import dcl_generator_v2_oracle as v2

VERSIONS = ("1", "2")
STUDY_SEEDS, HOLDOUT_SEEDS, ROUNDS = 1000, 128, 8
COLUMNS = {
    "seed": ["version", "index", "seed", "fingerprint", "descriptor_fingerprint_v0", "order_signature", "bytes", "generate_us", "rej_c1", "rej_c2", "rej_c3", "rej_c4", "rej_c5", "stream_blocks", "roundtrip_failures"],
    "sbox": ["version", "index", "round", "bijective", "delta", "nl", "degree", "fixed_points", "cycle_count", "table_sha256", "analysis_us"],
    "py_sbox": ["seed_index", "round", "delta", "nl", "degree", "fixed_points", "table_sha256"],
}


def load(path, kind, key_fields, expected, problems):
    if not os.path.exists(path):
        problems.append(f"missing file {os.path.basename(path)}")
        return {}
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != COLUMNS[kind]:
            problems.append(f"{os.path.basename(path)}: unexpected columns {reader.fieldnames}")
        rows = list(reader)
    table = {}
    for r in rows:
        if None in r or any(v is None or v == "" for v in r.values()):
            problems.append(f"{os.path.basename(path)}: empty or extra field in {r}")
        key = tuple(r.get(k, "") for k in key_fields)
        if key in table:
            problems.append(f"{os.path.basename(path)}: duplicate key {key}")
        table[key] = r
    if set(table) != expected or len(rows) != len(expected):
        problems.append(f"{os.path.basename(path)}: key set differs (rows {len(rows)}, expected {len(expected)}, missing {len(expected - set(table))}, unexpected {len(set(table) - expected)})")
    return table


def regenerate(r):
    seed = bytes.fromhex(r["seed"])
    if r["version"] == "1":
        rounds, _ = v1.generate(seed)
        data, manual = v1.serialize(seed, rounds), v1.serialize_manual(rounds)
    else:
        rounds, _, _ = v2.generate_v2(seed)
        data, manual = v2.serialize(seed, rounds), v2.serialize_manual(rounds)
    sig = "-".join("".join(str(t) for t, _ in rd) for rd in rounds)
    return hashlib.sha256(data).hexdigest(), hashlib.sha256(manual).hexdigest(), sig


def main(d):
    problems = []
    mism = 0
    study = load(os.path.join(d, "m04_study_per_seed.csv"), "seed", ("version", "index"), {(v, str(i)) for v in VERSIONS for i in range(STUDY_SEEDS)}, problems)
    holdout = load(os.path.join(d, "m04_holdout_per_seed.csv"), "seed", ("version", "index"), {(v, str(i)) for v in VERSIONS for i in range(HOLDOUT_SEEDS)}, problems)
    compared = 0
    for r in list(study.values()) + list(holdout.values()):
        compared += 1
        if regenerate(r) != (r["fingerprint"], r["descriptor_fingerprint_v0"], r["order_signature"]):
            mism += 1
    print(f"profiles compared: {compared}, mismatches: {mism}")
    if compared != len(VERSIONS) * (STUDY_SEEDS + HOLDOUT_SEEDS):
        problems.append("not every profile was compared")
    sb = load(os.path.join(d, "m04_study_per_sbox.csv"), "sbox", ("version", "index", "round"),
              {(v, str(i), str(r)) for v in VERSIONS for i in range(STUDY_SEEDS) for r in range(ROUNDS)}, problems)
    for ver in VERSIONS:
        py = load(os.path.join(d, f"m04_py_sbox_metrics_v{ver}.csv"), "py_sbox", ("seed_index", "round"),
                  {(str(i), str(r)) for i in range(STUDY_SEEDS) for r in range(ROUNDS)}, problems)
        m = 0
        cnt = 0
        for (i, rd), b in py.items():
            a = sb.get((ver, i, rd))
            if a is None:
                problems.append(f"C# S-box row missing v{ver} #{i} r{rd}")
                continue
            cnt += 1
            if (a["delta"], a["nl"], a["degree"], a["fixed_points"], a["table_sha256"]) != (b["delta"], b["nl"], b["degree"], b["fixed_points"], b["table_sha256"]):
                m += 1
        print(f"V{ver} S-boxes compared: {cnt} (python rows {len(py)}), mismatches: {m}")
        mism += m
    for p in problems[:25]:
        print("PROBLEM", p)
    print(f"mismatches: {mism}, structural problems: {len(problems)}")
    return 1 if mism or problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
