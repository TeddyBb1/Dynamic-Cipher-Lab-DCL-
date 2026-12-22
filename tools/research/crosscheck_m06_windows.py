#!/usr/bin/env python3
"""Cross-check of the multi-round window minima: C# analyzer (m06_multiround_windows_cs.csv) against the Python dynamic program (m06_multiround_windows.csv).
The key set is derived from the experiment DESIGN (datasets/counts, directions, rounds 2..8, starts 0..8-R), not from the data; duplicates, missing and surplus rows fail.
Every field, the version (exactly 4) and the chain column (length = rounds, popcounts sum to minimum) are validated per row. Python covers a superset of seeds; every C# row must match its Python row, and every designed C# key must exist. Exit code 1 on any problem."""
import csv
import os
import re
import sys

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "crypto", "data")
CS_DESIGN = {"study": 10, "holdout_m06": 6}
PY_DESIGN = {"study": 50, "holdout_m06": 16}
COLS_CS = ["version", "dataset", "index", "direction", "start", "rounds", "minimum"]
COLS_PY = COLS_CS + ["chain"]
CS_ROWS, PY_ROWS = 896, 3696
VERSION = "4"
INT_RE = re.compile(r"[0-9]+")
CHAIN_WORD_RE = re.compile(r"[0-9a-f]{4}")


def design(counts):
    return {(ds, i, d, s, R) for ds, n in counts.items() for i in range(n) for d in ("diff", "lin")
            for R in range(2, 9) for s in range(0, 8 - R + 1)}


def fail(msg):
    raise SystemExit(f"FAIL {msg}")


def uint(field, what, path, row):
    if not INT_RE.fullmatch(field):
        fail(f"{what} is not a non-negative integer ({field!r}) in {path}: {row}")
    return int(field)


def load(path, cols, counts):
    """Strictly parse one result file; returns {key: minimum}. Every deviation from the design is a failure."""
    if not os.path.isfile(path):
        fail(f"missing file {path}")
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    if not rows or rows[0] != cols:
        fail(f"header of {path} is {rows[0] if rows else None}, expected {cols}")
    out = {}
    for row in rows[1:]:
        if len(row) != len(cols):
            fail(f"row with {len(row)} fields, expected {len(cols)}, in {path}: {row}")
        if any(f.strip() == "" for f in row):
            fail(f"empty field in {path}: {row}")
        if row[0] != VERSION:
            fail(f"version {row[0]!r} is not {VERSION!r} in {path}: {row}")
        ds = row[1]
        if ds not in counts:
            fail(f"invalid dataset name {ds!r} in {path}: {row}")
        idx = uint(row[2], "index", path, row)
        if idx >= counts[ds]:
            fail(f"index {idx} out of range for {ds} (0..{counts[ds] - 1}) in {path}: {row}")
        if row[3] not in ("diff", "lin"):
            fail(f"direction {row[3]!r} is not diff/lin in {path}: {row}")
        start, rounds = uint(row[4], "start", path, row), uint(row[5], "rounds", path, row)
        if not 2 <= rounds <= 8 or not 0 <= start <= 8 - rounds:
            fail(f"start/rounds out of range in {path}: {row}")
        minimum = uint(row[6], "minimum", path, row)
        if len(cols) == 8:
            words = row[7].split("-")
            if len(words) != rounds or not all(CHAIN_WORD_RE.fullmatch(w) for w in words):
                fail(f"malformed chain (need {rounds} four-digit lowercase hex words) in {path}: {row}")
            if sum(int(w, 16).bit_count() for w in words) != minimum:
                fail(f"chain popcount sum differs from minimum in {path}: {row}")
        key = (ds, idx, row[3], start, rounds)
        if key in out:
            fail(f"duplicate key {key} in {path}")
        out[key] = minimum
    expected = design(counts)
    if set(out) != expected:
        fail(f"{path}: key set differs from design: missing {len(expected - set(out))}, surplus {len(set(out) - expected)}")
    return out


def main(cs_path=None, py_path=None):
    cs = load(cs_path or os.path.join(D, "m06_multiround_windows_cs.csv"), COLS_CS, CS_DESIGN)
    py = load(py_path or os.path.join(D, "m06_multiround_windows.csv"), COLS_PY, PY_DESIGN)
    if len(cs) != CS_ROWS or len(py) != PY_ROWS:
        fail(f"expected {CS_ROWS} C# and {PY_ROWS} Python keys, got {len(cs)} and {len(py)}")
    bad = [(k, cs[k], py[k]) for k in sorted(cs) if cs[k] != py[k]]
    if bad:
        fail(f"{len(bad)} mismatches, first: {bad[:3]}")
    for name, tab in (("C#", cs), ("Python", py)):
        low = [(k, v) for k, v in tab.items() if v < 5 * (k[4] // 2) + (k[4] % 2)]
        if low:
            fail(f"{name}: {len(low)} minima below the proved lemma floor 5*floor(R/2)+(R mod 2), first {low[:3]}")
    print(f"OK {len(cs)} C# keys == Python rows ({len(py)} Python keys validated, version 4, chains consistent), 0 mismatches")


if __name__ == "__main__":
    main(*sys.argv[1:3])
