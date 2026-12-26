#!/usr/bin/env python3
"""Negative regression tests for D-12 (duplicate records) and D-13 (incomplete datasets) in the M09 scripts.

Usage: python -I test_m09_schema.py <repo root>   -> exit 0 if every test passes.
Uses the real m09_small.csv and m09_main.csv; writes modified copies to a fresh temporary directory created by this run and removes only that directory.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import m09_schema  # noqa: E402

REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..")
DATA = os.path.join(REPO, "docs", "crypto", "data", "m09")
SMALL = [("v4", "study", 0, 0), ("v4", "study", 1, 0), ("v4", "holdout", 0, 1), ("aes", "aes", 0, 0),
         ("affine", "control", 0, 0), ("nomix", "control", 0, 0), ("slide", "control", 0, 0)]
SMALL_IDS = set().union(*(m09_schema.instance_rows(*i) for i in SMALL))


def lines(path):
    with open(path, newline="") as fh:
        return fh.read().splitlines()


def write(path, text_lines):
    with open(path, "w", newline="\n") as fh:
        fh.write("\n".join(text_lines) + "\n")


def expect_reject(name, path, expected, fragment, **kw):
    try:
        m09_schema.read_rows(path, expected, **kw)
    except m09_schema.SchemaError as ex:
        assert fragment in str(ex), f"{name}: rejected for another reason: {ex}"
        print(f"PASS {name}: {fragment}")
        return
    raise AssertionError(f"{name}: accepted")


def run_script(args):
    return subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True)


def main():
    tmp = tempfile.mkdtemp(prefix="dcl-m09-schema-")
    try:
        small, main_csv = lines(os.path.join(DATA, "m09_small.csv")), lines(os.path.join(DATA, "m09_main.csv"))
        assert len(m09_schema.read_rows(os.path.join(DATA, "m09_small.csv"), SMALL_IDS, n_av=16)) == 58
        assert len(m09_schema.read_rows(os.path.join(DATA, "m09_main.csv"), m09_schema.main_expected(), n_av=256)) == 3264
        print("PASS valid small (58) and main (3264) files accepted")

        cases = {
            "duplicate row (D-12)": (small + [small[5]], "duplicate record"),
            "duplicate with different values (D-12)": (small + [small[5].replace(",16,", ",16,9", 1)], "duplicate record"),
            "missing row (D-13)": (small[:10] + small[11:], "1 expected records missing"),
            "missing instance (D-13)": ([small[0]] + small[9:], "8 expected records missing"),
            "header only (D-13)": (small[:1], "58 expected records missing"),
            "unexpected instance": (small + [small[1].replace("v4,study,0,0", "v4,study,9,0", 1)], "1 unexpected records"),
            "renamed column": ([small[0].replace("m1_sum,", "m1_total,")] + small[1:], "header differs"),
            "reordered columns": ([small[0].replace("index,key", "key,index")] + small[1:], "header differs"),
            "missing column": ([small[0].rsplit(",", 1)[0]] + small[1:], "header differs"),
            "extra field in a row": (small[:3] + [small[3] + ",7"] + small[4:], "fields, expected"),
            "short row": (small[:3] + [small[3].rsplit(",", 1)[0]] + small[4:], "fields, expected"),
            "non-integer value": (small[:3] + [small[3].replace(",16,", ",1.6,", 1)] + small[4:], "is not an integer"),
            "unknown class": (small + ["v5" + small[1][2:]], "unknown class"),
            "empty file": ([], "empty file"),
        }
        for name, (content, fragment) in cases.items():
            p = os.path.join(tmp, "case.csv")
            if content:
                write(p, content)
            else:
                open(p, "w").close()
            expect_reject(name, p, SMALL_IDS, fragment, n_av=16)
        p = os.path.join(tmp, "nav.csv")
        write(p, small)
        expect_reject("wrong n_av", p, SMALL_IDS, "n_av=16, expected 256", n_av=256)

        # The scripts themselves refuse such files (exit 2) and print no statistics.
        write(os.path.join(tmp, "dup_small.csv"), small + [small[7]])
        r = run_script([os.path.join(HERE, "m09_crosscheck.py"), os.path.join(tmp, "dup_small.csv")])
        assert r.returncode == 2 and "duplicate record" in r.stdout and "identical" not in r.stdout, r.stdout + r.stderr
        print("PASS m09_crosscheck.py exits 2 on a duplicate record (D-12)")
        d = os.path.join(tmp, "incomplete")
        os.mkdir(d)
        write(os.path.join(d, "m09_main.csv"), main_csv[:-8])  # the last instance's 8 rounds removed
        r = run_script([os.path.join(HERE, "m09_analyze.py"), d, REPO])
        assert r.returncode == 2 and "8 expected records missing" in r.stdout, r.stdout + r.stderr
        assert not os.path.exists(os.path.join(d, "m09_summary.json")), "summary written from an incomplete dataset"
        print("PASS m09_analyze.py exits 2 on an incomplete dataset and writes no summary (D-13)")
        d3 = os.path.join(tmp, "fewer")
        os.mkdir(d3)
        write(os.path.join(d3, "m09_main.csv"), main_csv[:-1] + [main_csv[-1].replace(",256,", ",128,", 1)])  # one round measured with half the samples
        r = run_script([os.path.join(HERE, "m09_analyze.py"), d3, REPO])
        assert r.returncode == 2 and "n_av=128, expected 256" in r.stdout, r.stdout + r.stderr
        print("PASS m09_analyze.py exits 2 on a record with fewer samples (D-13)")
        d2 = os.path.join(tmp, "dupmain")
        os.mkdir(d2)
        write(os.path.join(d2, "m09_main.csv"), main_csv[:-1] + [main_csv[1]])  # last row replaced by a duplicate of the first
        r = run_script([os.path.join(HERE, "m09_analyze.py"), d2, REPO])
        assert r.returncode == 2 and "duplicate record" in r.stdout, r.stdout + r.stderr
        print("PASS m09_analyze.py exits 2 on a duplicate record")
    finally:
        shutil.rmtree(tmp)
    print("all M09 schema tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
