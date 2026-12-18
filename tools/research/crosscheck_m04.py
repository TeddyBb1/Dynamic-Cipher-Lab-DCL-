#!/usr/bin/env python3
"""Cross-checks the C# M04 experiment output against the independent Python oracles (standard library only).

Usage: python -I crosscheck_m04.py <data-dir>   (run from tools/research so the oracle modules are importable)
Regenerates with the oracles: V1/V2 profile fingerprints for the 1,000 M03 seeds and the 128 holdout seeds. It compares them, and the per-S-box metrics
and table digests stored in m04_py_sbox_metrics_v{1,2}.csv (made by dcl_sbox_analysis_numpy.py), with the C# CSV files. Exit code 1 on any mismatch.
"""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hashlib
import dcl_generator_v1_oracle as v1
import dcl_generator_v2_oracle as v2


def rows(path):
    return list(csv.DictReader(open(path, newline="")))


def main(d):
    bad = 0
    cs = rows(os.path.join(d, "m04_study_per_seed.csv")) + [dict(r, study="holdout") for r in rows(os.path.join(d, "m04_holdout_per_seed.csv"))]
    for r in cs:
        seed = bytes.fromhex(r["seed"])
        if r["version"] == "1":
            rounds, _ = v1.generate(seed)
            data = v1.serialize(seed, rounds)
            manual = v1.serialize_manual(rounds)
        else:
            rounds, _, _ = v2.generate_v2(seed)
            data, manual = v2.serialize(seed, rounds), v2.serialize_manual(rounds)
        sig = "-".join("".join(str(t) for t, _ in rd) for rd in rounds)
        got = (hashlib.sha256(data).hexdigest(), hashlib.sha256(manual).hexdigest(), sig)
        if got != (r["fingerprint"], r["descriptor_fingerprint_v0"], r["order_signature"]):
            bad += 1
    print(f"profiles compared: {len(cs)}, mismatches: {bad}")
    sb = rows(os.path.join(d, "m04_study_per_sbox.csv"))
    for ver in ("1", "2"):
        c = [r for r in sb if r["version"] == ver]
        p = rows(os.path.join(d, f"m04_py_sbox_metrics_v{ver}.csv"))
        mism = sum(1 for a, b in zip(c, p) if (a["index"], a["round"], a["delta"], a["nl"], a["degree"], a["fixed_points"], a["table_sha256"])
                   != (b["seed_index"], b["round"], b["delta"], b["nl"], b["degree"], b["fixed_points"], b["table_sha256"]))
        print(f"V{ver} S-boxes compared: {len(c)} (python rows {len(p)}), mismatches: {mism}")
        bad += mism + abs(len(c) - len(p))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main(sys.argv[1])
