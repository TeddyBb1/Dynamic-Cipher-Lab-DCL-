#!/usr/bin/env python3
"""Strict reader of M09 raw rows (closes D-12 and D-13).

Every M09 CSV is checked before any statistic is computed:
- the header is exactly COLUMNS, in order, with no extra or missing field in any row;
- every numeric field is a decimal integer;
- every (class, dataset, index, key, round) identifier is unique (D-12: a duplicate used to overwrite silently);
- the set of identifiers is exactly the expected set: none missing (D-13: an incomplete file used to be analysed), none extra.
"""
import csv

COLUMNS = ["class", "dataset", "index", "key", "round", "n_av", "m1_sum", "m1_sumsq", "m1_wsumsq", "m1_min", "m1_max", "m1_maxdev", "m1_zero",
           "m3_m", "m3_maxdev", "m3_const", "m4_sets", "m4_zero", "m5_pairs", "m5_hold", "m6_n", "m6_hold"]
TEXT = ("class", "dataset")
ROUNDS = {"v4": 8, "aes": 10, "affine": 8, "nomix": 8, "slide": 8}


class SchemaError(ValueError):
    """The file does not have the M09 structure; no statistic may be computed from it."""


def identifier(row):
    return (row["class"], row["dataset"], int(row["index"]), int(row["key"]), int(row["round"]))


def instance_rows(cls, dataset, index, key):
    """The identifiers of one instance: one row per round."""
    return {(cls, dataset, index, key, r) for r in range(1, ROUNDS[cls] + 1)}


def main_expected():
    """The pre-registered main set (M09_EXPERIMENTAL_PROTOCOL.md, sections 2 and 3)."""
    ids = set()
    for i in range(128):
        for k in (0, 1):
            ids |= instance_rows("v4", "study", i, k)
    for i in range(32):
        for k in (0, 1):
            ids |= instance_rows("v4", "holdout", i, k)
    for i in range(32):
        ids |= instance_rows("aes", "aes", i, 0)
    for cls in ("affine", "nomix", "slide"):
        for i in range(16):
            ids |= instance_rows(cls, "control", i, 0)
    return ids


def read_rows(path, expected, n_av=None, as_int=True):
    """Reads and validates path against the exact identifier set expected. Returns the rows (numeric fields as int if as_int)."""
    with open(path, newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            raise SchemaError(f"{path}: empty file") from None
        if header != COLUMNS:
            raise SchemaError(f"{path}: header differs from the M09 columns (missing {[c for c in COLUMNS if c not in header]}, "
                              f"unexpected {[c for c in header if c not in COLUMNS]}, or a different order)")
        rows, seen = [], set()
        for line, fields in enumerate(reader, start=2):
            if len(fields) != len(COLUMNS):
                raise SchemaError(f"{path}:{line}: {len(fields)} fields, expected {len(COLUMNS)}")
            row = dict(zip(COLUMNS, fields))
            for c in COLUMNS:
                if c in TEXT:
                    if not row[c]:
                        raise SchemaError(f"{path}:{line}: empty {c}")
                elif not _is_int(row[c]):
                    raise SchemaError(f"{path}:{line}: {c}={row[c]!r} is not an integer")
            if row["class"] not in ROUNDS:
                raise SchemaError(f"{path}:{line}: unknown class {row['class']!r}")
            ident = identifier(row)
            if ident in seen:
                raise SchemaError(f"{path}:{line}: duplicate record {ident}")
            seen.add(ident)
            if n_av is not None and int(row["n_av"]) != n_av:
                raise SchemaError(f"{path}:{line}: n_av={row['n_av']}, expected {n_av}")
            if as_int:
                for c in COLUMNS:
                    if c not in TEXT:
                        row[c] = int(row[c])
            rows.append(row)
    missing, extra = expected - seen, seen - expected
    if missing or extra:
        raise SchemaError(f"{path}: incomplete or unexpected dataset: {len(missing)} expected records missing "
                          f"(first {sorted(missing)[:3]}), {len(extra)} unexpected records (first {sorted(extra)[:3]})")
    return rows


def _is_int(text):
    body = text[1:] if text.startswith("-") else text
    return body.isascii() and body.isdigit()
