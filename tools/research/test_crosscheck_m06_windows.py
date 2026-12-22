"""Negative tests for crosscheck_m06_windows.py: every test damages a COPY of the two CSV files in a temp dir and requires the check to fail."""
import csv
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "..", "docs", "crypto", "data")
spec = importlib.util.spec_from_file_location("crosscheck", os.path.join(HERE, "crosscheck_m06_windows.py"))
cc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cc)


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.reader(fh))


def write_rows(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        csv.writer(fh, lineterminator="\n").writerows(rows)


class CrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cs = os.path.join(self.tmp, "cs.csv")
        self.py = os.path.join(self.tmp, "py.csv")
        shutil.copy(os.path.join(DATA, "m06_multiround_windows_cs.csv"), self.cs)
        shutil.copy(os.path.join(DATA, "m06_multiround_windows.csv"), self.py)
        self.csr = read_rows(self.cs)
        self.pyr = read_rows(self.py)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_check(self):
        write_rows(self.cs, self.csr)
        write_rows(self.py, self.pyr)
        with redirect_stdout(io.StringIO()):
            cc.main(self.cs, self.py)

    def fails(self, fragment=None):
        with self.assertRaises(SystemExit) as ctx:
            self.run_check()
        self.assertIn("FAIL", str(ctx.exception))
        if fragment:
            self.assertIn(fragment, str(ctx.exception))

    def test_unmodified_passes(self):
        self.assertEqual(len(self.csr) - 1, 896)
        self.assertEqual(len(self.pyr) - 1, 3696)
        self.run_check()

    def test_unmodified_real_files_pass(self):
        with redirect_stdout(io.StringIO()):
            cc.main()

    def test_version_999_all_rows_python(self):
        for r in self.pyr[1:]:
            r[0] = "999"
        self.fails("version")

    def test_version_999_all_rows_cs(self):
        for r in self.csr[1:]:
            r[0] = "999"
        self.fails("version")

    def test_version_999_single_row_python(self):
        self.pyr[1234][0] = "999"
        self.fails("version")

    def test_version_999_single_row_cs(self):
        self.csr[400][0] = "999"
        self.fails("version")

    def test_version_empty(self):
        self.pyr[10][0] = ""
        self.fails()

    def test_version_non_numeric(self):
        self.csr[10][0] = "v4"
        self.fails("version")

    def test_version_3(self):
        self.csr[10][0] = "3"
        self.fails("version")

    def test_remove_all_study_rows_python(self):
        self.pyr = [self.pyr[0]] + [r for r in self.pyr[1:] if r[1] != "study"]
        self.assertEqual(len(self.pyr) - 1, 896)
        self.fails("missing 2800")

    def test_remove_all_study_rows_cs(self):
        self.csr = [self.csr[0]] + [r for r in self.csr[1:] if r[1] != "study"]
        self.assertEqual(len(self.csr) - 1, 336)
        self.fails("missing 560")

    def test_drop_one_row_python(self):
        del self.pyr[500]
        self.fails("missing 1")

    def test_drop_one_row_cs(self):
        del self.csr[500]
        self.fails("missing 1")

    def test_duplicate_row_python(self):
        self.pyr.append(list(self.pyr[7]))
        self.fails("duplicate")

    def test_duplicate_row_cs(self):
        self.csr.append(list(self.csr[7]))
        self.fails("duplicate")

    def test_extra_row_python(self):
        r = list(self.pyr[1])
        r[2] = "50"
        self.pyr.append(r)
        self.fails("out of range")

    def test_extra_row_cs_surplus_dataset(self):
        r = list(self.csr[1])
        r[1] = "extra"
        self.csr.append(r)
        self.fails("dataset")

    def test_extra_column_python(self):
        for r in self.pyr:
            r.append("x")
        self.fails("header")

    def test_extra_column_cs_single_row(self):
        self.csr[5].append("x")
        self.fails("fields")

    def test_swapped_identifiers_python(self):
        self.pyr[3][3], self.pyr[3][2] = self.pyr[3][2], self.pyr[3][3]
        self.fails()

    def test_swapped_start_rounds_cs(self):
        self.csr[2][4], self.csr[2][5] = self.csr[2][5], self.csr[2][4]
        self.fails()

    def test_blank_field_python(self):
        self.pyr[9][4] = ""
        self.fails("empty")

    def test_blank_chain_python(self):
        self.pyr[9][7] = ""
        self.fails("empty")

    def test_whitespace_field_cs(self):
        self.csr[9][6] = "  "
        self.fails("empty")

    def test_minimum_below_lemma_floor_cs(self):
        r = next(r for r in self.csr[1:] if r[5] == "8")
        r[6] = str(int(r[6]) - 1 if int(r[6]) > 20 else 19)
        self.fails()

    def test_minimum_at_lemma_floor_minus_one_both_files(self):
        # consistent damage in both files (C# == Python, chain popcount adjusted) must still trip the lemma floor
        target = None
        for i, r in enumerate(self.pyr[1:], 1):
            if r[1] == "study" and r[5] == "2":
                target = i
                break
        key = tuple(self.pyr[target][1:6])
        self.pyr[target][6] = "4"
        self.pyr[target][7] = "0001-0007"  # popcount 1 + 3 = 4
        for r in self.csr[1:]:
            if tuple(r[1:6]) == key:
                r[6] = "4"
        self.fails("lemma floor")

    def test_minimum_negative(self):
        self.csr[20][6] = "-5"
        self.fails("minimum")

    def test_minimum_non_integer(self):
        self.csr[20][6] = "5.0"
        self.fails("minimum")

    def test_minimum_mismatch_python_chain_consistent(self):
        r = self.pyr[2]
        r[6] = str(int(r[6]) + 1)
        self.fails()

    def test_chain_wrong_length(self):
        r = self.pyr[2]
        r[7] = r[7] + "-0001"
        self.fails("chain")

    def test_chain_popcount_mismatch(self):
        r = self.pyr[2]
        r[7] = "ffff" + r[7][4:]
        self.fails("chain popcount")

    def test_wrong_dataset_name_python(self):
        self.pyr[5][1] = "holdout"
        self.fails("dataset")

    def test_index_out_of_range_cs(self):
        self.csr[5][2] = "10"
        self.fails("out of range")

    def test_index_non_integer(self):
        self.csr[5][2] = "a"
        self.fails("index")

    def test_index_negative(self):
        self.csr[5][2] = "-1"
        self.fails("index")

    def test_direction_invalid(self):
        self.csr[5][3] = "xor"
        self.fails("direction")

    def test_rounds_out_of_range(self):
        self.csr[5][5] = "9"
        self.fails("out of range")

    def test_start_out_of_range(self):
        self.csr[5][4] = "7"
        self.fails("out of range")

    def test_missing_file_cs(self):
        os.remove(self.cs)
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()):
                cc.main(self.cs, self.py)

    def test_missing_file_python(self):
        os.remove(self.py)
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()):
                cc.main(self.cs, self.py)

    def test_header_changed_python(self):
        self.pyr[0][0] = "ver"
        self.fails("header")

    def test_header_column_order_cs(self):
        self.csr[0][1], self.csr[0][2] = self.csr[0][2], self.csr[0][1]
        self.fails("header")

    def test_empty_file(self):
        self.csr = []
        self.fails("header")


if __name__ == "__main__":
    unittest.main()
