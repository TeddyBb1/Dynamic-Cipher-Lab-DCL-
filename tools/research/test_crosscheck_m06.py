#!/usr/bin/env python3
"""Negative tests of crosscheck_m06.py (standard library only). Run: python -I test_crosscheck_m06.py [data-dir]

The Python oracle expectation is recomputed ONCE (about 20 minutes with 6 processes; set DCL_M06_CACHE to a file to keep/reuse the oracle output, the cache is
keyed by a digest of the oracle sources and holds no C# data). Each case then copies the data directory, damages one table in a specific way and requires the
cross-check to FAIL (non-zero result); the unmodified copy must pass.
"""
import contextlib, csv, io, json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crosscheck_m06 as cc

DATA = sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.path.join(HERE, "..", "..", "docs", "crypto", "data")
if len(sys.argv) > 1:
    del sys.argv[1:]
CACHE = os.environ.get("DCL_M06_CACHE") or os.path.join(tempfile.gettempdir(), "dcl_m06_expected.pkl")
EXPECTED = None
PROFILES, LAYERS, SUMMARY = "m06_profiles.csv", "m06_layers.csv", "m06_comparison_summary.json"


def setUpModule():
    global EXPECTED
    EXPECTED = cc.compute_expected(6, CACHE)


def read(path):
    with open(path, newline="") as f:
        return list(csv.reader(f))


def write(path, rows):
    with open(path, "w", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)


def quiet(fn, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def first(rows, pred):
    return next(i for i, r in enumerate(rows) if i > 0 and pred(r))


class M06(unittest.TestCase):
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

    def edit_json(self, fn):
        p = os.path.join(self.tmp, SUMMARY)
        with open(p) as f:
            d = json.load(f)
        d = fn(d) or d
        with open(p, "w") as f:
            json.dump(d, f, indent=2)

    def assertFails(self):
        self.assertNotEqual(quiet(cc.main, self.tmp, expected=EXPECTED), 0)

    def test_unmodified_data_pass(self):
        self.assertEqual(quiet(cc.main, self.tmp, expected=EXPECTED), 0)

    # ---- dropping rows
    def test_drop_one_profile_row(self):
        self.edit(PROFILES, lambda r: r[:100] + r[101:])
        self.assertFails()

    def test_drop_last_profile_row(self):
        self.edit(PROFILES, lambda r: r[:-1])
        self.assertFails()

    def test_drop_one_layer_row(self):
        self.edit(LAYERS, lambda r: r[:5000] + r[5001:])
        self.assertFails()

    def test_drop_all_but_one_layer_row(self):
        self.edit(LAYERS, lambda r: r[:2])
        self.assertFails()

    def test_drop_all_v4_holdout_m06_profile_rows(self):
        self.edit(PROFILES, lambda r: [x for x in r if not (x[0] == "4" and x[1] == "holdout_m06") or x[0] == "version"])
        self.assertFails()

    def test_drop_all_v4_holdout_m06_layer_rows(self):
        self.edit(LAYERS, lambda r: [x for x in r if not (x[0] == "4" and x[1] == "holdout_m06") or x[0] == "version"])
        self.assertFails()

    def test_drop_all_rows_of_version_1(self):
        self.edit(LAYERS, lambda r: [x for x in r if x[0] != "1"])
        self.assertFails()

    def test_drop_all_rows_of_one_dataset(self):
        self.edit(PROFILES, lambda r: [x for x in r if x[1] != "holdout_m05"])
        self.assertFails()

    def test_drop_all_data_rows(self):
        self.edit(PROFILES, lambda r: r[:1])
        self.assertFails()

    # ---- duplicates
    def test_duplicate_profile_row_appended(self):
        self.edit(PROFILES, lambda r: r + [r[7]])
        self.assertFails()

    def test_duplicate_replacing_another_profile_row(self):
        self.edit(PROFILES, lambda r: r[:10] + [r[9]] + r[11:])
        self.assertFails()

    def test_duplicate_replacing_another_layer_row(self):
        self.edit(LAYERS, lambda r: r[:2000] + [r[1999]] + r[2001:])
        self.assertFails()

    def test_duplicate_layer_row_appended(self):
        self.edit(LAYERS, lambda r: r + [r[3]])
        self.assertFails()

    # ---- identifiers
    def test_change_version_identifier_in_profiles(self):
        def f(r):
            r[3][0] = "9"
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_index_identifier_in_layers(self):
        def f(r):
            r[5][2] = "999999"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_dataset_identifier_in_layers(self):
        def f(r):
            r[7000][1] = "holdout_m07"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_round_identifier_in_layers(self):
        def f(r):
            r[10][3] = "8"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_swap_keys_of_two_profile_rows(self):
        def f(r):
            a, b = 5, 3000
            r[a][:3], r[b][:3] = r[b][:3], r[a][:3]
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_swap_keys_of_two_v4_layer_rows(self):
        def f(r):
            a = first(r, lambda x: x[0] == "4")
            r[a][:4], r[a + 1][:4] = r[a + 1][:4], r[a][:4]
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    # ---- extra rows / columns
    def test_extra_profile_row(self):
        self.edit(PROFILES, lambda r: r + [["4", "holdout_m06", "128"] + r[1][3:]])
        self.assertFails()

    def test_extra_layer_row(self):
        self.edit(LAYERS, lambda r: r + [["4", "study", "0", "8"] + r[1][4:]])
        self.assertFails()

    def test_extra_column_in_layers(self):
        self.edit(LAYERS, lambda r: [row + (["extra"] if i == 0 else ["x"]) for i, row in enumerate(r)])
        self.assertFails()

    def test_extra_field_in_single_profile_row(self):
        def f(r):
            r[4].append("junk")
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_missing_column_in_profiles(self):
        self.edit(PROFILES, lambda r: [row[:-1] for row in r])
        self.assertFails()

    def test_renamed_column(self):
        def f(r):
            r[0][4] = "fingerprint2"
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    # ---- blank fields
    def test_blank_fingerprint(self):
        def f(r):
            r[20][4] = ""
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_blank_timing_field(self):
        def f(r):
            r[20][12] = ""
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_blank_layer_field(self):
        def f(r):
            r[4000][8] = ""
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_non_numeric_timing_field(self):
        def f(r):
            r[20][12] = "fast"
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    # ---- changed values
    def test_change_fingerprint(self):
        def f(r):
            r[8][4] = "0" * 64
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_seed(self):
        def f(r):
            r[8][3] = "0" * 64
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_order_signature(self):
        def f(r):
            r[8][9] = "99999-" + r[8][9][6:]
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_bytes_consumed(self):
        def f(r):
            r[3000][10] = str(int(r[3000][10]) + 1)
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_sboxes_ok_of_v4_profile(self):
        def f(r):
            i = first(r, lambda x: x[0] == "4")
            r[i][7] = "7"
            return r
        self.edit(PROFILES, f)
        self.assertFails()

    def test_change_v4_layer_branch_diff_5_to_4(self):
        def f(r):
            i = first(r, lambda x: x[0] == "4")
            r[i][8] = "4"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_v4_layer_branch_lin_5_to_6(self):
        def f(r):
            i = first(r, lambda x: x[0] == "4")
            r[i][10] = "6"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_v4_exact_flag(self):
        def f(r):
            i = first(r, lambda x: x[0] == "4")
            r[i][9] = "0"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_v1_layer_branch(self):
        def f(r):
            i = first(r, lambda x: x[0] == "1" and x[8] == "4")
            r[i][8] = "5"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_matrix_hex(self):
        def f(r):
            r[300][4] = "0" * 32
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_matrix_mds_flag(self):
        def f(r):
            i = first(r, lambda x: x[5] == "1")
            r[i][5] = "0"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_matrix_branch_numbers(self):
        def f(r):
            i = first(r, lambda x: x[0] == "3")
            r[i][6] = "4"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    def test_change_nonaligned_rotations_of_v4(self):
        def f(r):
            i = first(r, lambda x: x[0] == "4")
            r[i][12] = "1"
            return r
        self.edit(LAYERS, f)
        self.assertFails()

    # ---- files
    def test_delete_profiles_file(self):
        os.remove(os.path.join(self.tmp, PROFILES))
        self.assertFails()

    def test_delete_layers_file(self):
        os.remove(os.path.join(self.tmp, LAYERS))
        self.assertFails()

    def test_delete_summary_file(self):
        os.remove(os.path.join(self.tmp, SUMMARY))
        self.assertFails()

    # ---- summary JSON
    def test_corrupt_summary_json_truncated(self):
        p = os.path.join(self.tmp, SUMMARY)
        with open(p) as f:
            s = f.read()
        with open(p, "w") as f:
            f.write(s[: len(s) // 2])
        self.assertFails()

    def test_summary_json_not_an_object(self):
        with open(os.path.join(self.tmp, SUMMARY), "w") as f:
            f.write("[]")
        self.assertFails()

    def test_summary_changed_count(self):
        def f(d):
            d["v4/study"]["layers_with_both_5"] -= 1
        self.edit_json(f)
        self.assertFails()

    def test_summary_changed_distribution(self):
        def f(d):
            d["v1/study"]["layer_b_diff"]["4"] += 1
        self.edit_json(f)
        self.assertFails()

    def test_summary_removed_group(self):
        def f(d):
            del d["v4/holdout_m06"]
        self.edit_json(f)
        self.assertFails()

    def test_summary_extra_group(self):
        def f(d):
            d["v5/study"] = dict(d["v4/study"])
        self.edit_json(f)
        self.assertFails()

    def test_summary_removed_field(self):
        def f(d):
            del d["v3/holdout_m05"]["mds_matrices"]
        self.edit_json(f)
        self.assertFails()

    def test_summary_extra_field(self):
        def f(d):
            d["v2/study"]["surprise"] = 1
        self.edit_json(f)
        self.assertFails()

    def test_summary_changed_mean_bytes_consumed(self):
        def f(d):
            d["v4/study"]["mean_bytes_consumed"] += 1.0
        self.edit_json(f)
        self.assertFails()

    def test_summary_changed_distinct_count(self):
        def f(d):
            d["v4/holdout_m04"]["distinct_fingerprints"] = 127
        self.edit_json(f)
        self.assertFails()

    def test_summary_group_swapped(self):
        def f(d):
            d["v1/study"], d["v4/study"] = d["v4/study"], d["v1/study"]
        self.edit_json(f)
        self.assertFails()

    def test_summary_missing_timing_field(self):
        def f(d):
            del d["v4/study"]["mean_generate_micros"]
        self.edit_json(f)
        self.assertFails()


if __name__ == "__main__":
    unittest.main(verbosity=1)
