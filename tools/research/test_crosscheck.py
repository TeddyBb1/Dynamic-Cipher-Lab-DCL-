#!/usr/bin/env python3
"""Negative tests of crosscheck_m05.py and crosscheck_m04.py (standard library only). Run: python -I test_crosscheck.py [data-dir]

Each case copies the data directory, damages one table in a specific way and requires the cross-check to FAIL (non-zero result); the unmodified copy must pass.
"""
import contextlib, csv, io, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crosscheck_m04, crosscheck_m05

DATA = sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.path.join(HERE, "..", "..", "docs", "crypto", "data")
if len(sys.argv) > 1:
    del sys.argv[1:]


def read(path):
    with open(path, newline="") as f:
        r = csv.reader(f)
        return list(r)


def write(path, rows):
    with open(path, "w", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


class Base(unittest.TestCase):
    main = None

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        for n in os.listdir(DATA):
            if n.endswith((".csv", ".json")):
                shutil.copy(os.path.join(DATA, n), self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def edit(self, name, fn):
        p = os.path.join(self.tmp, name)
        rows = read(p)
        write(p, fn(rows))

    def assertFails(self):
        self.assertNotEqual(quiet(self.main.main, self.tmp), 0)


class M05(Base):
    main = crosscheck_m05

    def test_unmodified_data_pass(self):
        self.assertEqual(quiet(self.main.main, self.tmp), 0)

    def test_dropping_191_of_192_whole_round_rows_fails(self):
        self.edit("m05_py_wholeround.csv", lambda r: r[:2])  # header + one data row
        self.assertFails()

    def test_dropping_one_whole_round_row_fails(self):
        self.edit("m05_py_wholeround.csv", lambda r: r[:5] + r[6:])
        self.assertFails()

    def test_dropping_csharp_whole_round_rows_fails(self):
        self.edit("m05_wholeround.csv", lambda r: [x for x in r if not (x[0] == "2" and x[1] == "1")])
        self.assertFails()

    def test_duplicate_row_fails(self):
        self.edit("m05_py_wholeround.csv", lambda r: r + [r[7]])
        self.assertFails()

    def test_duplicate_replacing_another_row_fails(self):
        self.edit("m05_py_matrices.csv", lambda r: r[:10] + [r[9]] + r[11:])
        self.assertFails()

    def test_modified_identifier_fails(self):
        def f(r):
            r[5][2] = "999"
            return r
        self.edit("m05_py_wholeround.csv", f)
        self.assertFails()

    def test_modified_version_identifier_fails(self):
        def f(r):
            r[3][0] = "9"
            return r
        self.edit("m05_study_per_matrix.csv", f)
        self.assertFails()

    def test_unexpected_extra_row_fails(self):
        self.edit("m05_py_profiles.csv", lambda r: r + [["3", "study", "1000", "00" * 32, "aa" * 32, "51234"]])
        self.assertFails()

    def test_unexpected_column_fails(self):
        self.edit("m05_py_sbox_v3.csv", lambda r: [row + (["extra"] if i == 0 else ["x"]) for i, row in enumerate(r)])
        self.assertFails()

    def test_empty_field_fails(self):
        def f(r):
            r[4][4] = ""
            return r
        self.edit("m05_py_matrices.csv", f)
        self.assertFails()

    def test_changed_value_fails(self):
        def f(r):
            r[8][3] = "0" * 64
            return r
        self.edit("m05_study_per_seed.csv", f)
        self.assertFails()

    def test_missing_file_fails(self):
        os.remove(os.path.join(self.tmp, "m05_holdout_m05_per_sbox.csv"))
        self.assertFails()

    def test_truncated_study_fails(self):
        self.edit("m05_study_per_sbox.csv", lambda r: r[:-1])
        self.assertFails()


class M04(Base):
    main = crosscheck_m04

    def test_unmodified_data_pass(self):
        self.assertEqual(quiet(self.main.main, self.tmp), 0)

    def test_dropped_python_rows_fail(self):
        self.edit("m04_py_sbox_metrics_v2.csv", lambda r: r[:100])
        self.assertFails()

    def test_dropped_csharp_rows_fail(self):
        self.edit("m04_study_per_sbox.csv", lambda r: r[:-5])
        self.assertFails()

    def test_duplicate_fails(self):
        self.edit("m04_study_per_seed.csv", lambda r: r[:3] + [r[2]] + r[4:])
        self.assertFails()

    def test_modified_identifier_fails(self):
        def f(r):
            r[7][1] = "5000"
            return r
        self.edit("m04_holdout_per_seed.csv", f)
        self.assertFails()

    def test_changed_digest_fails(self):
        def f(r):
            r[9][-1] = "0" * 64
            return r
        self.edit("m04_py_sbox_metrics_v1.csv", f)
        self.assertFails()

    def test_changed_fingerprint_fails(self):
        def f(r):
            r[10][3] = "0" * 64
            return r
        self.edit("m04_study_per_seed.csv", f)
        self.assertFails()


if __name__ == "__main__":
    unittest.main(verbosity=1)
