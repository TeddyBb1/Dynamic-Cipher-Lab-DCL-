#!/usr/bin/env python3
"""Cross-check of the DCL key schedule v1: C# (DclKeySchedule, dumped by KeyScheduleCrossCheckDump with DCL_M07_KS_DUMP) against the independent
Python oracle dcl_keyschedule_oracle.py (hand-written HKDF on hmac/hashlib, no shared code with C#).

The 1,024 input tuples are re-derived HERE from the design rule (KeyScheduleCrossCheckDump.cs), never taken from the data: the CSV must contain exactly
those rows, with exactly those inputs, and every output column must equal the oracle. Missing, duplicate, surplus or malformed rows, wrong columns, wrong
inputs and wrong outputs all fail (exit code 1).
Usage: python -I crosscheck_m07_keyschedule.py [csv]      default: docs/crypto/data/m07_keyschedule_cs.csv
"""
import csv
import hashlib
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dcl_keyschedule_oracle as ks  # noqa: E402

DEFAULT = os.path.join(HERE, "..", "..", "docs", "crypto", "data", "m07_keyschedule_cs.csv")
COLS = ["index", "mode", "aead_id", "n", "master_key", "salt", "k_a", "k_t", "round_keys", "iv"]
ROWS = 1024
BOUNDARY = [1, 2, 8, 9, 127, 128, 255, 256]
HEX_RE = re.compile(r"[0-9a-f]*")
INT_RE = re.compile(r"[0-9]+")


def fail(msg):
    raise SystemExit(f"FAIL {msg}")


def design(i):
    mk = hashlib.sha256(b"DCL-M07-KS-XCHECK" + struct.pack(">I", i)).digest()
    salt = hashlib.sha256(mk).digest()
    n = BOUNDARY[i] if i < len(BOUNDARY) else 1 + salt[0] % 16
    return mk, salt, 1 + (i & 1), 1 + ((i >> 1) & 1), n


def main(path=None):
    path = path or DEFAULT
    if not os.path.isfile(path):
        fail(f"missing file {path}")
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    if not rows or rows[0] != COLS:
        fail(f"header is {rows[0] if rows else None}, expected {COLS}")
    seen = set()
    checks = 0
    for row in rows[1:]:
        if len(row) != len(COLS):
            fail(f"row with {len(row)} fields, expected {len(COLS)}: {row[:4]}")
        if not all(INT_RE.fullmatch(f) for f in row[:4]):
            fail(f"non-integer identifier field: {row[:4]}")
        if not all(HEX_RE.fullmatch(f) and f for f in row[4:]):
            fail(f"field is not non-empty lowercase hex in row {row[0]}")
        i = int(row[0])
        if not 0 <= i < ROWS:
            fail(f"index {i} out of range 0..{ROWS - 1}")
        if i in seen:
            fail(f"duplicate index {i}")
        seen.add(i)
        mk, salt, mode, aead, n = design(i)
        if (int(row[1]), int(row[2]), int(row[3]), row[4], row[5]) != (mode, aead, n, mk.hex(), salt.hex()):
            fail(f"inputs of row {i} differ from the design rule")
        s = ks.schedule(mk, salt, mode, aead, n)
        expected = {"k_a": s["k_a"].hex(), "k_t": s["k_t"].hex(), "round_keys": b"".join(s["round_keys"]).hex(), "iv": s["iv"].hex()}
        for col, value in expected.items():
            got = row[COLS.index(col)]
            if got != value:
                fail(f"row {i} column {col}: C# {got[:32]}... != oracle {value[:32]}...")
            checks += 1
    if seen != set(range(ROWS)):
        fail(f"key set differs from design: missing {len(set(range(ROWS)) - seen)}")
    if len(rows) - 1 != ROWS:
        fail(f"expected {ROWS} rows, got {len(rows) - 1}")
    print(f"OK {ROWS} tuples (inputs re-derived from the design rule), {checks} output comparisons (K_A, K_T, round keys, IV), 0 mismatches")


if __name__ == "__main__":
    main(*sys.argv[1:2])
