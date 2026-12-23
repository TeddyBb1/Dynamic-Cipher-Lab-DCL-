#!/usr/bin/env python3
"""Markdown tables of M10_OPTIMIZATION_RESULTS.md from the raw CSV files of `DclBench --m10` and the M10 worker sweep.

  python -I m10_tables.py DATA_DIR            (DATA_DIR = docs/crypto/data/m10)

Inputs: ref_<os>.csv (M09 source 57c3383 with the M10 benchmark file), m10_<os>.csv (M10 source), sweep_<os>.csv. Prints to standard output.
Speed = plaintext MiB / median seconds. Factor = M09 median / M10 median (mode 2, and mode 1 above 16 MiB; mode 1 below is the same code). Nothing is estimated here: missing rows are shown as "not measured".
"""
import csv, os, sys


def load(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        rows = [r for r in csv.reader(line for line in f if not line.startswith("#"))]
    head, body = rows[0], rows[1:]
    return {(r[0], r[1], r[2], int(r[3])): dict(zip(head, r)) for r in body}


def size(n):
    return "0" if n == 0 else f"{n >> 20} MiB" if n >= 1 << 20 else f"{n >> 10} KiB"


def main():
    d = sys.argv[1]
    for osname in ("windows", "linux"):
        ref, new = load(os.path.join(d, f"ref_{osname}.csv")), load(os.path.join(d, f"m10_{osname}.csv"))
        if not new:
            continue
        print(f"\n#### {osname.capitalize()}: in-process steady state (median of repetitions; min-max in brackets)\n")
        print("| Mode | Operation | Size | M09 MiB/s | M10 MiB/s | M10 median ms (min-max) | Reps | Factor | M10 allocated MiB |")
        print("| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |")
        for key in sorted((k for k in new if k[0] == "steady"), key=lambda k: (k[1] != "2", k[1], k[3], k[2] == "decrypt")):
            n, r = new[key], ref.get(key)
            mode = {"2": "2 (DCL-128 + AES-GCM)", "1": "1 (AES-GCM only)", "1-chacha20": "1 (ChaCha20-Poly1305 only)"}[key[1]]
            refs = f"{float(r['mib_per_s_median']):.2f}" if r else "not measured"
            if key[1].startswith("1") and key[3] <= 16 << 20:
                factor = "same code"  # mode 1 changed only above the pooled limit (16 MiB): a difference here is run-to-run variation
            else:
                factor = f"{float(r['median_ms']) / float(n['median_ms']):.1f}x" if r else "-"
            print(f"| {mode} | {key[2]} | {size(key[3])} | {refs} | {float(n['mib_per_s_median']):.2f} | {float(n['median_ms']):.2f} ({float(n['min_ms']):.2f}-{float(n['max_ms']):.2f}) | {n['reps']} | {factor} | {int(n['allocated_bytes']) / 1048576:.1f} |")
        print(f"\n#### {osname.capitalize()}: fixed cost, first call and whole CLI process (64 MiB)\n")
        print("| Measurement | Mode | Operation | M09 median ms | M10 median ms | M09 peak working set MiB | M10 peak working set MiB |")
        print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: |")
        for key in sorted(k for k in new if k[0] != "steady"):
            n, r = new[key], ref.get(key)
            cli = key[0] == "cli_process"
            ws = lambda x: f"{int(x['allocated_bytes']) / 1048576:.0f}" if x and cli else "-"
            ms = lambda x: f"{float(x['median_ms']):.4f}" if x else "not measured"
            label = f"{key[0]} {size(key[3])}" if cli else key[0]
            print(f"| {label} | {key[1]} | {key[2]} | {ms(r)} | {ms(n)} | {ws(r)} | {ws(n)} |")
    for osname in ("windows", "linux"):
        p = os.path.join(d, f"sweep_{osname}.csv")
        if not os.path.exists(p):
            continue
        with open(p, encoding="utf-8") as f:
            rows = list(csv.DictReader(line for line in f if not line.startswith("#")))
        sweep = [r for r in rows if r["measurement"] == "decrypt_blocks_10MiB"]
        one = float(sweep[0]["median_ms"])
        print(f"\n#### {osname.capitalize()}: CBC decryption of 10 MiB by worker count (DecryptBlocks only)\n")
        print("| Workers | Median ms | ns per block | Speed-up |")
        print("| ---: | ---: | ---: | ---: |")
        for r in sweep:
            print(f"| {r['workers']} | {float(r['median_ms']):.1f} | {r['ns_per_block']} | {one / float(r['median_ms']):.2f}x |")
        print(f"\n#### {osname.capitalize()}: single operations (ns per call or per block)\n")
        print("| Measurement | ns |")
        print("| :--- | ---: |")
        for r in rows:
            if r["measurement"].startswith(("mixcolumns", "pipeline")):
                print(f"| {r['measurement']} | {r['ns_per_block']} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
