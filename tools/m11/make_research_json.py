#!/usr/bin/env python3
"""Builds web/src/data/research.json, the precomputed measurements shown on the /research page, from committed M09 and M10 raw results.
Nothing is measured here; every number is copied or taken as a median from the named source files.
Usage: python -I tools/m11/make_research_json.py <repo root>"""
import csv
import hashlib
import json
import os
import sys

repo = sys.argv[1]
data = os.path.join(repo, "docs", "crypto", "data")


def sha(path):
    return hashlib.sha256(open(path, "rb").read().replace(b"\r\n", b"\n")).hexdigest()[:16]


summary_path = os.path.join(data, "m09", "m09_summary.json")
s = json.load(open(summary_path))
configs = [("v4 study", "V4 study"), ("aes", "AES-128"), ("affine", "affine S-box"), ("nomix", "no mixing"), ("slide", "slide")]
avalanche = []
for key, label in configs:
    rows = sorted(((int(k.split("/")[1]), v) for k, v in s["table1"].items() if k.split("/")[0] == key))
    avalanche.append(dict(config=label, rounds=[dict(round=r, instances=v["instances"], weight_min=round(v["mean_weight"][0], 2), weight_median=round(v["mean_weight"][1], 2),
                                                     weight_max=round(v["mean_weight"][2], 2), flagged_m1=v["flagged"]["M1"]) for r, v in rows]))
verdicts = {m: s["table2"][m]["verdicts"] for m in s["table2"]}


def bench(path):
    out = {}
    with open(path, newline="") as fh:
        for r in csv.DictReader(line for line in fh if not line.startswith("#")):
            if r["kind"] == "steady":
                out[(r["mode"], r["operation"], int(r["bytes"]))] = float(r["mib_per_s_median"])
    return out


throughput = []
for system in ("windows", "linux"):
    ref, new = bench(os.path.join(data, "m10", f"ref_{system}.csv")), bench(os.path.join(data, "m10", f"m10_{system}.csv"))
    for size in (65536, 1048576, 10485760, 67108864):
        row = dict(system=system, bytes=size)
        for op in ("encrypt", "decrypt"):
            row[f"dcl_{op}_m09"] = ref.get(("2", op, size))
            row[f"dcl_{op}_m10"] = new.get(("2", op, size))
            row[f"aes_{op}_m10"] = new.get(("1", op, size))
            row[f"chacha_{op}_m10"] = new.get(("1-chacha20", op, size))
        throughput.append(row)

sources = {p: sha(os.path.join(data, p)) for p in ("m09/m09_summary.json", "m10/ref_windows.csv", "m10/m10_windows.csv", "m10/ref_linux.csv", "m10/m10_linux.csv")}
out = dict(note="Precomputed in M09 and M10 on one laptop (Intel i7-13650HX; Windows 11 and Ubuntu 22.04 in WSL2). Not measured by this page.",
           sources=sources, avalanche=avalanche, verdicts=verdicts, throughput=throughput)
dest = os.path.join(repo, "web", "src", "data", "research.json")
with open(dest, "w", newline="\n") as fh:
    json.dump(out, fh, indent=1)
print("written", dest)
