import contextlib
import io
import json
import os
import tempfile
import unittest

from ohlcvlint import cli, core


def make_csv(path, rows, header="date,open,high,low,close,volume"):
    with open(path, "w") as fh:
        fh.write(header + "\n")
        for r in rows:
            fh.write(",".join(str(x) for x in r) + "\n")


def clean_rows(n=40, start_day=1):
    rows, price = [], 100.0
    for i in range(n):
        d = "2024-02-%02d" % (start_day + i) if start_day + i <= 28 else "2024-03-%02d" % (start_day + i - 28)
        c = price * (1.001 if i % 2 else 0.999)
        rows.append([d, price, max(price, c) * 1.002, min(price, c) * 0.998, c, 1000 + i])
        price = c
    return rows


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class LintTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "d.csv")

    def lint(self, rows, header="date,open,high,low,close,volume", **kw):
        make_csv(self.path, rows, header)
        cols, data = core.load(self.path)
        return core.lint(cols, data, **kw)

    def rules(self, findings):
        return {f["rule"] for f in findings}

    def test_clean_data_has_no_findings(self):
        self.assertEqual(self.lint(clean_rows()), [])

    def test_inconsistent_bar(self):
        rows = clean_rows()
        rows[5][2] = rows[5][3] - 1
        f = self.lint(rows)
        self.assertIn("OHLC001", self.rules(f))
        self.assertEqual([x["line"] for x in f if x["rule"] == "OHLC001"], [7])

    def test_non_positive_and_negative_volume(self):
        rows = clean_rows()
        rows[3][4] = 0
        rows[4][5] = -5
        r = self.rules(self.lint(rows))
        self.assertTrue({"OHLC002", "OHLC003"} <= r)

    def test_duplicate_and_out_of_order(self):
        rows = clean_rows()
        rows[7][0] = rows[6][0]
        rows[10][0], rows[11][0] = rows[11][0], rows[10][0]
        r = self.rules(self.lint(rows))
        self.assertTrue({"OHLC004", "OHLC005"} <= r)

    def test_gap(self):
        rows = clean_rows()
        del rows[10:20]
        self.assertIn("OHLC006", self.rules(self.lint(rows)))

    def test_extreme_move_and_split(self):
        rows = clean_rows()
        for r in rows[20:]:
            for k in (1, 2, 3, 4):
                r[k] = r[k] / 2
        r = self.rules(self.lint(rows))
        self.assertTrue({"OHLC007", "OHLC012"} <= r)

    def test_spike_reverts(self):
        rows = clean_rows()
        rows[15][4] = rows[15][4] * 1.25
        rows[15][2] = rows[15][4] * 1.01
        self.assertIn("OHLC009", self.rules(self.lint(rows)))

    def test_stale_run(self):
        rows = clean_rows()
        for r in rows[10:16]:
            r[4] = rows[10][4]
            r[2] = rows[10][4] * 1.01
            r[3] = rows[10][4] * 0.99
        f = self.lint(rows)
        self.assertIn("OHLC008", self.rules(f))

    def test_zero_volume_run_including_at_end(self):
        rows = clean_rows()
        for r in rows[-6:]:
            r[5] = 0
        self.assertIn("OHLC011", self.rules(self.lint(rows)))

    def test_missing_and_unparsable(self):
        rows = clean_rows()
        rows[2][4] = ""
        rows[3][1] = "abc"
        rows[4][0] = "not-a-date"
        f = self.lint(rows)
        self.assertEqual(len([x for x in f if x["rule"] == "OHLC010"]), 3)

    def test_close_only_file_and_epoch_times(self):
        rows = [[1700000000 + 86400 * i, 100 + (i % 3) * 0.1] for i in range(30)]
        f = self.lint(rows, header="timestamp,close")
        self.assertEqual(f, [])

    def test_epoch_milliseconds_equal_seconds(self):
        self.assertEqual(core.parse_ts("1700000000"), core.parse_ts("1700000000000"))

    def test_parse_ts_formats(self):
        a = core.parse_ts("2024-01-02")
        self.assertEqual(core.parse_ts("2024-01-02 00:00:00"), a)
        self.assertEqual(core.parse_ts("2024-01-02T00:00:00Z"), a)
        with self.assertRaises(ValueError):
            core.parse_ts("garbage")

    def test_missing_close_column_rejected(self):
        make_csv(self.path, [[1, 2]], header="a,b")
        with self.assertRaises(ValueError):
            core.load(self.path)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "d.csv")

    def test_exit_codes(self):
        make_csv(self.path, clean_rows())
        self.assertEqual(run_cli([self.path])[0], 0)
        rows = clean_rows()
        rows[5][2] = 1
        make_csv(self.path, rows)
        self.assertEqual(run_cli([self.path])[0], 1)

    def test_strict_fails_on_warnings(self):
        rows = clean_rows()
        del rows[10:20]
        make_csv(self.path, rows)
        self.assertEqual(run_cli([self.path])[0], 0)
        self.assertEqual(run_cli([self.path, "--strict"])[0], 1)
        self.assertEqual(run_cli([self.path, "--strict", "--ignore", "OHLC006"])[0], 0)

    def test_json_output(self):
        rows = clean_rows()
        rows[5][2] = 1
        make_csv(self.path, rows)
        code, out, _ = run_cli([self.path, "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["errors"], 1)
        self.assertEqual(data["bars"], 40)

    def test_errors_and_list_rules(self):
        self.assertEqual(run_cli([])[0], 2)
        self.assertEqual(run_cli([self.path + ".x"])[0], 2)
        self.assertEqual(run_cli(["--ignore", "NOPE", self.path])[0], 2)
        make_csv(self.path, clean_rows())
        self.assertEqual(run_cli([self.path, "--stale-run", "1"])[0], 2)
        code, out, _ = run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("OHLC012", out)


if __name__ == "__main__":
    unittest.main()
