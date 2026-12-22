"""Negative tests for crosscheck_m07_keyschedule.py: each test damages a COPY of the C# dump in a temp dir and requires the cross-check to fail."""
import csv
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cc7", os.path.join(HERE, "crosscheck_m07_keyschedule.py"))
cc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cc)


def flip_hex(s, pos=0):
    return s[:pos] + ("0" if s[pos] != "0" else "1") + s[pos + 1:]


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "ks.csv")
        shutil.copy(cc.DEFAULT, self.path)
        with open(self.path, newline="", encoding="utf-8") as fh:
            self.rows = list(csv.reader(fh))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def check(self):
        with open(self.path, "w", newline="", encoding="utf-8") as fh:
            csv.writer(fh, lineterminator="\n").writerows(self.rows)
        with redirect_stdout(io.StringIO()):
            cc.main(self.path)

    def fails(self, fragment=None):
        with self.assertRaises(SystemExit) as ctx:
            self.check()
        self.assertIn("FAIL", str(ctx.exception))
        if fragment:
            self.assertIn(fragment, str(ctx.exception))

    def test_unmodified_passes(self):
        self.assertEqual(len(self.rows) - 1, 1024)
        self.check()

    def test_drop_one_row(self):
        del self.rows[500]
        self.fails("missing")

    def test_drop_all_but_one(self):
        self.rows = self.rows[:2]
        self.fails("missing")

    def test_duplicate_row(self):
        self.rows.append(list(self.rows[3]))
        self.fails("duplicate")

    def test_surplus_index(self):
        r = list(self.rows[1])
        r[0] = "1024"
        self.rows.append(r)
        self.fails("out of range")

    def test_extra_column(self):
        for r in self.rows:
            r.append("00")
        self.fails("header")

    def test_header_changed(self):
        self.rows[0][6] = "ka"
        self.fails("header")

    def test_blank_field(self):
        self.rows[10][9] = ""
        self.fails("hex")

    def test_uppercase_hex(self):
        self.rows[10][6] = self.rows[10][6].upper()
        self.fails("hex")

    def test_mode_changed(self):
        self.rows[5][1] = "2" if self.rows[5][1] == "1" else "1"
        self.fails("design")

    def test_n_changed(self):
        self.rows[1][3] = "9"
        self.fails("design")

    def test_master_key_changed(self):
        self.rows[7][4] = flip_hex(self.rows[7][4])
        self.fails("design")

    def test_salt_changed(self):
        self.rows[7][5] = flip_hex(self.rows[7][5], 63)
        self.fails("design")

    def test_k_a_changed(self):
        self.rows[100][6] = flip_hex(self.rows[100][6], 5)
        self.fails("k_a")

    def test_k_t_changed(self):
        self.rows[100][7] = flip_hex(self.rows[100][7], 63)
        self.fails("k_t")

    def test_last_round_key_byte_changed(self):
        self.rows[8][8] = flip_hex(self.rows[8][8], len(self.rows[8][8]) - 1)
        self.fails("round_keys")

    def test_round_keys_truncated(self):
        self.rows[8][8] = self.rows[8][8][:-32]
        self.fails("round_keys")

    def test_iv_changed(self):
        self.rows[1024][9] = flip_hex(self.rows[1024][9])
        self.fails("iv")

    def test_k_a_and_k_t_swapped(self):
        self.rows[20][6], self.rows[20][7] = self.rows[20][7], self.rows[20][6]
        self.fails("k_a")

    def test_index_non_integer(self):
        self.rows[3][0] = "x"
        self.fails("integer")

    def test_missing_file(self):
        os.remove(self.path)
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()):
                cc.main(self.path)

    def test_empty_file(self):
        self.rows = []
        self.fails("header")


if __name__ == "__main__":
    unittest.main()
