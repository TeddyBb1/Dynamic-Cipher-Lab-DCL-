#!/usr/bin/env python3
"""Derived statistics and tables of M09 from the raw rows (M09_EXPERIMENTAL_PROTOCOL.md, sections 4 to 6).

Usage: python -I m09_analyze.py <data dir with m09_main.csv [m09_followup.csv]> <repo root>
Writes m09_summary.json and m09_tables.md into the data dir and prints the follow-up list (protocol section 6).
"""
import csv
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m09_schema  # noqa: E402

Z_SAC, Z_BAL, M4_MIN = 5.41, 4.47, 8
LAST = {"v4": 8, "aes": 10, "affine": 8, "nomix": 8, "slide": 8}
FLOOR = {2: 5, 3: 6, 4: 10, 5: 11, 6: 15, 7: 16, 8: 20}  # M06 lemma floor of active S-boxes


def load(path, expected, n_av=None):
    """D-13: the rows must be exactly the expected record set, with the M09 columns (m09_schema)."""
    return m09_schema.read_rows(path, expected, n_av)


def derive(r):
    n, m = r["n_av"], r["m3_m"]
    cells = 128 * 128
    mean_w = r["m1_sum"] / (n * 128)
    r["mean_weight"] = mean_w
    r["weight_sd"] = math.sqrt(max(r["m1_wsumsq"] / (n * 128) - mean_w ** 2, 0.0))
    r["sac_max_z"] = r["m1_maxdev"] / math.sqrt(n)
    r["sac_cell_sd"] = math.sqrt(max(r["m1_sumsq"] / cells - (r["m1_sum"] / cells) ** 2, 0.0))
    r["bal_max_z"] = r["m3_maxdev"] / math.sqrt(m)
    r["flags"] = {
        "M1": r["sac_max_z"] > Z_SAC,
        "M2": r["m1_zero"] > 0,
        "M3": r["bal_max_z"] > Z_BAL,
        "M4": r["m4_zero"] >= M4_MIN,
        "M5": r["m5_hold"] >= 1,
        "M6": r["m6_hold"] >= 1 if r["m6_n"] else None,
    }
    return r


def q(values):
    v = sorted(values)
    if not v:
        return "-"
    return f"{v[0]:.3g} / {statistics.median(v):.3g} / {v[-1]:.3g}"


def first_clean_round(rows_by_round, metrics, last):
    """Smallest r from which none of the metrics is flagged at r and every later round; None if never."""
    best = None
    for r in range(last, 0, -1):
        if any(rows_by_round[r]["flags"][m] for m in metrics):
            break
        best = r
    return best


def ks_2samp(a, b):
    from scipy import stats  # diagnostic only
    res = stats.ks_2samp(a, b)
    return round(float(res.statistic), 4), round(float(res.pvalue), 4)


def pearson(a, b):
    if statistics.pstdev(a) == 0 or statistics.pstdev(b) == 0:
        return None
    return round(statistics.correlation(a, b), 3)


def main():
    data, repo = sys.argv[1], sys.argv[2]
    try:
        return run(data, repo)
    except m09_schema.SchemaError as ex:
        print("REJECTED:", ex)
        return 2


def run(data, repo):
    rows = [derive(r) for r in load(os.path.join(data, "m09_main.csv"), m09_schema.main_expected(), n_av=256)]
    inst = defaultdict(dict)
    for r in rows:
        inst[(r["class"], r["dataset"], r["index"], r["key"])][r["round"]] = r
    out, md = {}, []

    def group(cls, dataset=None):
        return {k: v for k, v in inst.items() if k[0] == cls and (dataset is None or k[1] == dataset)}

    groups = [("v4 study", group("v4", "study")), ("v4 holdout", group("v4", "holdout")), ("aes", group("aes")),
              ("affine", group("affine")), ("nomix", group("nomix")), ("slide", group("slide"))]

    # Table 1: per class and round.
    md += ["## Table 1. Flags and distributions per configuration and round", "",
           "Flagged = number of instances over the pre-registered threshold. Distributions: minimum / median / maximum over the instances.", "",
           "| Configuration | Round | Instances | M1 | M2 | M3 | M4 | M5 | Mean avalanche weight (ideal 64) | Weight SD (ideal 5.66) | Max SAC z | Max balance z |",
           "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- |"]
    t1 = {}
    for name, g in groups:
        rounds = sorted({r for v in g.values() for r in v})
        for rd in rounds:
            sel = [v[rd] for v in g.values()]
            flags = {m: sum(1 for s in sel if s["flags"][m]) for m in ("M1", "M2", "M3", "M4", "M5")}
            t1[f"{name}/{rd}"] = dict(instances=len(sel), flagged=flags,
                                      mean_weight=[min(s["mean_weight"] for s in sel), statistics.median(s["mean_weight"] for s in sel), max(s["mean_weight"] for s in sel)],
                                      sac_max_z=[min(s["sac_max_z"] for s in sel), statistics.median(s["sac_max_z"] for s in sel), max(s["sac_max_z"] for s in sel)],
                                      bal_max_z=[min(s["bal_max_z"] for s in sel), statistics.median(s["bal_max_z"] for s in sel), max(s["bal_max_z"] for s in sel)])
            md.append(f"| {name} | {rd} | {len(sel)} | " + " | ".join(str(flags[m]) for m in flags) + " | "
                      + " | ".join(q([s[k] for s in sel]) for k in ("mean_weight", "weight_sd", "sac_max_z", "bal_max_z")) + " |")
    out["table1"] = t1

    # Table 2: what each metric distinguishes at the last round (Q3).
    md += ["", "## Table 2. Q3: share of instances flagged at the last round, and verdict", "",
           "Distinguishes: at least 90 % of the control flagged while at most 1 % of V4-8 and of AES-10 are flagged. Missed: below 10 %. Otherwise inconclusive.", "",
           "| Metric | V4, 8 rounds | AES-128, 10 rounds | affine | nomix | slide | V4, 1 round | V4, 2 rounds | V4, 3 rounds |",
           "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"]
    v4all = {**group("v4", "study"), **group("v4", "holdout")}

    def share(g, rd, m):
        sel = [v[rd]["flags"][m] for v in g.values() if rd in v and v[rd]["flags"][m] is not None]
        return (sum(sel), len(sel))

    def verdict(c, ref_ok):
        k, n = c
        if n == 0:
            return "n/a"
        p = k / n
        if p >= 0.9 and ref_ok:
            return "distinguishes"
        if p < 0.1:
            return "missed"
        return "inconclusive"

    t2 = {}
    for m in ("M1", "M2", "M3", "M4", "M5", "M6"):
        ref = [share(v4all, 8, m), share(group("aes"), 10, m)]
        ref_ok = all(n == 0 or k / n <= 0.01 for k, n in ref)
        cells = {"v4-8": ref[0], "aes-10": ref[1]}
        for cls in ("affine", "nomix", "slide"):
            cells[cls] = share(group(cls), 8, m)
        for rd in (1, 2, 3):
            cells[f"v4-{rd}"] = share(v4all, rd, m)

        def fmt(key):
            k, n = cells[key]
            if n == 0:
                return "n/a"
            return f"{k}/{n}" + ("" if key in ("v4-8", "aes-10") else f" ({verdict(cells[key], ref_ok)})")
        t2[m] = {"counts": cells, "reference_ok": ref_ok, "verdicts": {key: verdict(cells[key], ref_ok) for key in cells if key not in ("v4-8", "aes-10")}}
        md.append(f"| {m} | " + " | ".join(fmt(k) for k in ("v4-8", "aes-10", "affine", "nomix", "slide", "v4-1", "v4-2", "v4-3")) + " |")
    out["table2"] = t2

    # Table 3: diffusion rounds.
    md += ["", "## Table 3. Round from which a metric is no longer flagged (every later round clean too)", "",
           "| Configuration | M1 and M2 (avalanche) | M3 (balance) | M4 (integral) | M5 (linearity) |", "| :--- | :--- | :--- | :--- | :--- |"]
    t3 = {}
    for name, g in [("v4 study", group("v4", "study")), ("v4 holdout", group("v4", "holdout")), ("aes", group("aes"))]:
        cols = {}
        for label, ms in (("avalanche", ("M1", "M2")), ("balance", ("M3",)), ("integral", ("M4",)), ("linearity", ("M5",))):
            dist = defaultdict(int)
            for v in g.values():
                dist[first_clean_round(v, ms, max(v))] += 1
            cols[label] = dict(sorted((str(k), c) for k, c in dist.items()))
        t3[name] = cols
        md.append(f"| {name} | " + " | ".join(", ".join(f"r{k}: {c}" for k, c in cols[c_].items()) for c_ in ("avalanche", "balance", "integral", "linearity")) + " |")
    out["table3"] = t3

    # Table 6: profiles whose dependency (M2 only, not affected by the chance flags of M1) is complete late.
    md += ["", "## Table 6. V4 profiles by the first round with every avalanche cell non-zero (M2 only), worst key of the two", "",
           "| Round | Profiles | Profiles from round 5 on (dataset/index) |", "| ---: | ---: | :--- |"]
    late = defaultdict(list)
    for (c, d, i, k), v in v4all.items():
        late[(d, i)].append(first_clean_round(v, ("M2",), 8))
    dist = defaultdict(list)
    for key, vals in late.items():
        dist[max(x if x is not None else 99 for x in vals)].append(key)
    t6 = {}
    for rd in sorted(dist):
        names = sorted(f"{d}/{i}" for d, i in dist[rd])
        t6[str(rd)] = dict(profiles=len(names), names=names if rd >= 5 else [])
        md.append(f"| {rd} | {len(names)} | {', '.join(names) if rd >= 5 else ''} |")
    t6["keys_disagree"] = sum(1 for vals in late.values() if len(set(vals)) > 1)
    md.append(f"\nProfiles whose two keys give a different round: {t6['keys_disagree']} of {len(late)}.")
    out["table6"] = t6

    # Table 7 (exploratory, added after the results, protocol section 9): MixColumns followed by MixColumns with no PermuteBytes between them.
    sys.path.insert(0, os.path.join(repo, "tools", "research"))
    import dcl_generator_v4_oracle as v4o  # profile generation only

    def stalls(d, i):
        rounds = v4o.generate_v4(hashlib.sha256(f"DCL-M09/seed/{d}/{i}".encode()).digest())
        gaps, perm, first = [], False, True
        for t in (t for r in rounds for t, _ in r if t in (2, 4)):
            if t == 2:
                perm = True
                continue
            if not first:
                gaps.append(perm)
            first, perm = False, False
        lead = 0
        for g in gaps:
            if g:
                break
            lead += 1
        return lead, gaps.count(False)

    md += ["", "## Table 7. Exploratory: transitions MixColumns -> MixColumns without PermuteBytes, by the round of Table 6", "",
           "| Round | Profiles | With such a transition between rounds 1 and 2 | Mean number over the 7 transitions |", "| ---: | ---: | ---: | ---: |"]
    t7 = {}
    for rd in sorted(dist):
        info = [stalls(d, i) for d, i in dist[rd]]
        lead = sum(1 for x in info if x[0] > 0)
        t7[str(rd)] = dict(profiles=len(info), leading=lead, mean_total=round(sum(x[1] for x in info) / len(info), 2))
        md.append(f"| {rd} | {len(info)} | {lead} | {t7[str(rd)]['mean_total']} |")
    out["table7_exploratory"] = t7

    # Q1: variation between profiles and keys, study against holdout.
    md += ["", "## Table 4. Q1: profile and key effects (V4)", "",
           "KS = two-sample Kolmogorov-Smirnov, study (256) against holdout (64): statistic, p-value. Correlation = Pearson between key 0 and key 1 of the same profile (160 profiles).", "",
           "| Round | Quantity | KS study vs holdout | Correlation key 0 vs key 1 |", "| ---: | :--- | :--- | :--- |"]
    t4 = {}
    for rd in (1, 2, 3, 4, 8):
        for qty in ("mean_weight", "sac_max_z", "m1_zero", "bal_max_z", "m4_zero"):
            a = [v[rd][qty] for v in group("v4", "study").values()]
            b = [v[rd][qty] for v in group("v4", "holdout").values()]
            k0 = {(d, i): v[rd][qty] for (c, d, i, k), v in v4all.items() if k == 0}
            k1 = {(d, i): v[rd][qty] for (c, d, i, k), v in v4all.items() if k == 1}
            keys = sorted(k0)
            ks = ks_2samp(a, b) if len(set(a + b)) > 1 else None
            cor = pearson([k0[x] for x in keys], [k1[x] for x in keys])
            t4[f"{rd}/{qty}"] = dict(ks=ks, corr=cor)
            md.append(f"| {rd} | {qty} | {ks if ks else 'constant'} | {cor if cor is not None else 'constant'} |")
    out["table4"] = t4

    # Q2: M06 active S-box minima (reused, not recomputed).
    m06 = os.path.join(repo, "docs", "crypto", "data", "m06_multiround_windows_cs.csv")
    with open(m06, newline="") as fh:
        w = [r for r in csv.DictReader(fh) if r["version"] == "4"]
    per = defaultdict(list)
    profiles = set()
    for r in w:
        per[int(r["rounds"])].append(int(r["minimum"]))
        profiles.add((r["dataset"], r["index"]))
    md += ["", f"## Table 5. Q2: active S-box lower bounds from M06 ({len(profiles)} V4 profiles, {len(w)} windows, both directions; not recomputed)", "",
           "| Rounds | Windows | Lemma floor | Minimum / median / maximum | Windows at the floor |", "| ---: | ---: | ---: | :--- | ---: |"]
    t5 = {}
    for rd in sorted(per):
        v = per[rd]
        at = sum(1 for x in v if x == FLOOR.get(rd))
        t5[rd] = dict(windows=len(v), floor=FLOOR.get(rd), min=min(v), median=statistics.median(v), max=max(v), at_floor=at)
        md.append(f"| {rd} | {len(v)} | {FLOOR.get(rd)} | {min(v)} / {statistics.median(v):g} / {max(v)} | {at} |")
    out["table5"] = t5

    # Follow-up list (protocol section 6).
    follow = [f"{c}/{d}/{i}/{k}" for (c, d, i, k), v in inst.items() if c in ("v4", "aes")
              and any(f for m, f in v[LAST[c]]["flags"].items() if m != "M6" and f)]
    out["followup_needed"] = follow
    fpath = os.path.join(data, "m09_followup.csv")
    if os.path.exists(fpath):
        fexp = set()
        for f in follow:
            c, d, i, k = f.split("/")
            fexp |= m09_schema.instance_rows(c, d, int(i), int(k))
        fr = [derive(r) for r in load(fpath, fexp)]
        res = {}
        for r in fr:
            if r["round"] == LAST[r["class"]]:
                res[f"{r['class']}/{r['dataset']}/{r['index']}/{r['key']}"] = {m: f for m, f in r["flags"].items() if f is not None}
        out["followup"] = res
        md += ["", "## Follow-up (4 times the data, fresh inputs)", ""] + [f"- {k}: flags {', '.join(m for m, f in v.items() if f) or 'none'}" for k, v in res.items()]

    proto = os.path.join(repo, "docs", "crypto", "M09_EXPERIMENTAL_PROTOCOL.md")
    out["environment"] = dict(python=sys.version.split()[0], platform=platform.platform(),
                              script_sha256=hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
                              data_sha256=hashlib.sha256(open(os.path.join(data, "m09_main.csv"), "rb").read()).hexdigest(),
                              protocol_commit=subprocess.run(["git", "-C", repo, "log", "-1", "--format=%h %cI", "--", "docs/crypto/M09_EXPERIMENTAL_PROTOCOL.md"], capture_output=True, text=True).stdout.strip(),
                              protocol_sha256_lf=hashlib.sha256(open(proto, "rb").read().replace(b"\r\n", b"\n")).hexdigest())
    with open(os.path.join(data, "m09_summary.json"), "w", newline="\n") as fh:
        json.dump(out, fh, indent=1, default=str)
    with open(os.path.join(data, "m09_tables.md"), "w", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    print("follow-up needed:", ";".join(follow) or "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
