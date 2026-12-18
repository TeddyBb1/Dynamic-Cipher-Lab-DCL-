#!/usr/bin/env python3
"""Strict cross-check of the C# M05 experiment output against the independent Python oracles (standard library only).

Usage: python -I crosscheck_m05.py <data-dir> [python-whole-round-seeds=4] [csharp-whole-round-seeds=10]
Compares, for the study seeds and both holdouts: canonical profile fingerprints and order signatures (V1, V2, V3), every mixing matrix with its MDS flag and
branch numbers, the V3 S-box metrics and table digests, and the whole-round exact branch numbers and single-byte minima, between m05_<study>_*.csv (C#) and
m05_py_*.csv (Python). Exit code 1 on any mismatch.

M06 hardening (the first version silently skipped missing rows and hid duplicates in dictionaries): every table must have exactly the expected key set
(no missing, duplicate or unexpected identifiers, no unexpected columns, no empty or malformed fields), the expected row counts are derived from the
experiment design (seeds x versions x rounds x directions) and not from the data, and every Python whole-round row must find its C# partner.
"""
import csv, os, sys

VERSIONS = ("1", "2", "3")
STUDIES = {"study": 1000, "holdout_m04": 128, "holdout_m05": 128}
ROUNDS = 8
EXPECTED_COLUMNS = {
    "per_seed": ["version", "index", "seed", "fingerprint", "descriptor_fingerprint_v0", "order_signature", "bytes", "generate_us", "rej_c1", "rej_c2", "rej_c3", "rej_c4", "rej_c5", "stream_blocks", "stream_bytes", "roundtrip_failures"],
    "per_matrix": ["version", "index", "round", "matrix", "mds", "b_diff", "b_linear"],
    "per_sbox": ["version", "index", "round", "bijective", "delta", "nl", "degree", "table_sha256"],
    "py_profiles": ["version", "study", "index", "seed", "fingerprint", "order_signature"],
    "py_matrices": ["version", "study", "index", "round", "matrix_hex", "mds", "b_diff", "b_linear"],
    "py_sbox_v3": ["index", "round", "bijective", "delta", "nonlinearity", "degree", "table_sha256"],
    "py_wholeround": ["version", "index", "round", "direction", "invertible", "single_byte_min_per_input_byte", "byte_dep_density", "exact_branch", "cap"],
    "wholeround": ["version", "index", "round", "invertible", "bit_dependency_count", "byte_dependency_density", "single_byte_min_forward", "single_byte_min_transpose", "min_forward", "min_transpose", "exact_branch_diff", "exact_diff_is_exact", "exact_branch_lin", "exact_lin_is_exact", "mix_branch_diff", "mix_branch_lin", "seconds"],
}


class Check:
    def __init__(self):
        self.bad = 0
        self.n = 0

    def __call__(self, cond, msg):
        self.n += 1
        if not cond:
            self.bad += 1
            if self.bad <= 25:
                print("MISMATCH", msg)


def load(path, kind, key_fields, expected_keys, check):
    """Reads a CSV strictly: exact columns, no empty fields, unique keys, key set equal to expected_keys. Returns {key: row}."""
    if not os.path.exists(path):
        check(False, f"missing file {os.path.basename(path)}")
        return {}
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        check(reader.fieldnames == EXPECTED_COLUMNS[kind], f"{os.path.basename(path)}: unexpected columns {reader.fieldnames}")
        rows = list(reader)
    table = {}
    for r in rows:
        check(None not in r and all(v is not None and v != "" for v in r.values()), f"{os.path.basename(path)}: empty or extra field in {r}")
        key = tuple(r.get(k, "") for k in key_fields)
        check(key not in table, f"{os.path.basename(path)}: duplicate key {key}")
        table[key] = r
    keys = set(table)
    check(keys == expected_keys, f"{os.path.basename(path)}: key set differs (missing {len(expected_keys - keys)}, unexpected {len(keys - expected_keys)}, rows {len(rows)}, expected {len(expected_keys)})")
    check(len(rows) == len(expected_keys), f"{os.path.basename(path)}: {len(rows)} rows, expected {len(expected_keys)}")
    return table


def keys(versions, indices, rounds=None, directions=None):
    out = set()
    for v in versions:
        for i in indices:
            for r in (rounds if rounds is not None else [None]):
                for d in (directions if directions is not None else [None]):
                    out.add(tuple(str(x) for x in (v, i, r, d) if x is not None))
    return out


def main(d, py_seeds=4, cs_seeds=10):
    c = Check()
    p = lambda name: os.path.join(d, name)
    py_profiles = load(p("m05_py_profiles.csv"), "py_profiles", ("version", "study", "index"),
                       {(v, s, str(i)) for v in VERSIONS for s, n in STUDIES.items() for i in range(n)}, c)
    py_matrices = load(p("m05_py_matrices.csv"), "py_matrices", ("version", "study", "index", "round"),
                       {(v, s, str(i), str(r)) for v in VERSIONS for s, n in STUDIES.items() for i in range(n) for r in range(ROUNDS)}, c)
    seen_profiles = seen_matrices = 0
    for study, n in STUDIES.items():
        seeds = load(p(f"m05_{study}_per_seed.csv"), "per_seed", ("version", "index"), keys(VERSIONS, range(n)), c)
        for (v, i), r in seeds.items():
            q = py_profiles.get((v, study, i))
            if q is None:
                continue
            seen_profiles += 1
            c(q["seed"] == r["seed"], f"seed {study} v{v} #{i}")
            c(q["fingerprint"] == r["fingerprint"], f"fingerprint {study} v{v} #{i}")
            c(q["order_signature"] == r["order_signature"], f"order {study} v{v} #{i}")
        matrices = load(p(f"m05_{study}_per_matrix.csv"), "per_matrix", ("version", "index", "round"), keys(VERSIONS, range(n), range(ROUNDS)), c)
        for (v, i, rd), r in matrices.items():
            q = py_matrices.get((v, study, i, rd))
            if q is None:
                continue
            seen_matrices += 1
            c(q["matrix_hex"] == r["matrix"], f"matrix {study} v{v} #{i} r{rd}")
            c(q["mds"] == r["mds"], f"mds {study} v{v} #{i} r{rd}")
            c(q["b_diff"] == r["b_diff"] and q["b_linear"] == r["b_linear"], f"branch {study} v{v} #{i} r{rd}")
        sboxes = load(p(f"m05_{study}_per_sbox.csv"), "per_sbox", ("version", "index", "round"), keys(VERSIONS, range(n), range(ROUNDS)), c)
        if study == "study":
            study_sboxes = sboxes
    total_profiles = len(VERSIONS) * sum(STUDIES.values())
    print(f"profiles compared: {seen_profiles} (python rows {len(py_profiles)}), matrices compared: {seen_matrices} (python rows {len(py_matrices)})")
    c(seen_profiles == total_profiles, "not every profile row was compared")
    c(seen_matrices == total_profiles * ROUNDS, "not every matrix row was compared")

    py_sbox = load(p("m05_py_sbox_v3.csv"), "py_sbox_v3", ("index", "round"), {(str(i), str(r)) for i in range(1000) for r in range(ROUNDS)}, c)
    count = 0
    for (v, i, rd), r in study_sboxes.items():
        if v != "3":
            continue
        q = py_sbox.get((i, rd))
        if q is None:
            continue
        count += 1
        c((q["bijective"], q["delta"], q["nonlinearity"], q["degree"], q["table_sha256"]) == (r["bijective"], r["delta"], r["nl"], r["degree"], r["table_sha256"]), f"sbox v3 #{i} r{rd}")
    print(f"V3 S-boxes compared: {count} (python rows {len(py_sbox)})")
    c(count == 8000, "not every V3 S-box was compared")

    cs = load(p("m05_wholeround.csv"), "wholeround", ("version", "index", "round"), keys(VERSIONS, range(cs_seeds), range(ROUNDS)), c)
    py_whole = load(p("m05_py_wholeround.csv"), "py_wholeround", ("version", "index", "round", "direction"),
                    keys(VERSIONS, range(py_seeds), range(ROUNDS), ("diff", "lin")), c)
    whole = 0
    for (v, i, rd, direction), r in py_whole.items():
        q = cs.get((v, i, rd))
        c(q is not None, f"whole-round C# partner missing for v{v} #{i} r{rd}")
        if q is None:
            continue
        whole += 1
        diff = direction == "diff"
        c(r["single_byte_min_per_input_byte"] == (q["single_byte_min_forward"] if diff else q["single_byte_min_transpose"]), f"single-byte minima v{v} #{i} r{rd} {direction}")
        expected = q["exact_branch_diff"] if diff else q["exact_branch_lin"]
        exact = q["exact_diff_is_exact"] if diff else q["exact_lin_is_exact"]
        c(exact in ("0", "1"), f"exact flag malformed v{v} #{i} r{rd}")
        c((r["exact_branch"] == expected) if exact == "1" else (r["exact_branch"] == ">=" + expected), f"exact branch v{v} #{i} r{rd} {direction}: py {r['exact_branch']} cs {expected} exact={exact}")
        c(r["invertible"] == q["invertible"], f"invertible v{v} #{i} r{rd}")
    print(f"whole-round layer-directions compared: {whole}")
    c(whole == len(VERSIONS) * py_seeds * ROUNDS * 2, "not every whole-round layer-direction was compared")
    print(f"checks: {c.n}, mismatches: {c.bad}")
    return 1 if c.bad else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main(args[0], int(args[1]) if len(args) > 1 else 4, int(args[2]) if len(args) > 2 else 10))
