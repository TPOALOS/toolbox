import contextlib
import io
import json
import os
import tempfile
import time
import unittest

import diskwatch as dw

DAY = 86400.0
NOW = 1_900_000_000.0
GB = 1000 ** 3


def fake_usage(used_gb=50, avail_gb=50, inodes=(100, 1000)):
    def fn(path):
        return {"used": used_gb * GB, "avail": avail_gb * GB, "total": (used_gb + avail_gb) * GB,
                "inodes_used": inodes[0] if inodes else None, "inodes_total": inodes[1] if inodes else None}
    return fn


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def check(self, **kw):
        kw.setdefault("usage_fn", fake_usage())
        kw.setdefault("now", NOW)
        return dw.check_path(self.d, kw.pop("warn", 80), kw.pop("crit", 90), kw.pop("inode_warn", 80),
                             kw.pop("inode_crit", 90), **kw)


class HelperTests(unittest.TestCase):
    def test_human(self):
        self.assertEqual(dw.human(0), "0 B")
        self.assertEqual(dw.human(1_500_000), "1.5 MB")
        self.assertEqual(dw.human(2 * GB), "2.0 GB")

    def test_percent_matches_df_semantics(self):
        self.assertEqual(dw.percent(90, 10), 90.0)
        self.assertEqual(dw.percent(0, 0), 0.0)

    def test_level_boundaries(self):
        self.assertEqual([dw.level(p, 80, 90) for p in (79.9, 80, 89.9, 90, 100)], ["OK", "WARN", "WARN", "CRIT", "CRIT"])

    def test_worst(self):
        self.assertEqual(dw.worst("OK", "CRIT", "WARN"), "CRIT")
        self.assertEqual(dw.worst("OK", "OK"), "OK")

    def test_real_usage_of_this_machine_is_sane(self):
        u = dw.usage_of(tempfile.gettempdir())
        self.assertGreater(u["total"], 0)
        self.assertGreaterEqual(u["used"], 0)
        self.assertGreaterEqual(u["avail"], 0)


class LevelTests(Base):
    def test_ok(self):
        r = self.check()
        self.assertEqual((r["level"], r["percent"], r["inode_percent"]), ("OK", 50.0, 10.0))

    def test_warn_and_crit_on_space(self):
        self.assertEqual(self.check(usage_fn=fake_usage(85, 15))["level"], "WARN")
        self.assertEqual(self.check(usage_fn=fake_usage(95, 5))["level"], "CRIT")

    def test_inodes_can_trigger_alone(self):
        r = self.check(usage_fn=fake_usage(10, 90, inodes=(950, 1000)))
        self.assertEqual((r["level"], r["percent"], r["inode_percent"]), ("CRIT", 10.0, 95.0))

    def test_filesystems_without_inode_counts(self):
        r = self.check(usage_fn=fake_usage(10, 90, inodes=None))
        self.assertEqual((r["level"], r["inode_percent"]), ("OK", None))

    def test_custom_thresholds(self):
        self.assertEqual(self.check(warn=40, crit=60)[ "level"], "WARN")


class ForecastTests(unittest.TestCase):
    def line(self, per_day_gb, days, start_gb=100):
        return [(NOW - (days - i) * DAY, (start_gb + per_day_gb * i) * GB) for i in range(days + 1)]

    def test_linear_growth(self):
        samples = self.line(5, 6)  # 5 GB per day, now at 130 GB
        left = dw.days_until_full(samples, 130 * GB, 200 * GB)
        self.assertAlmostEqual(left, 14.0, places=3)

    def test_not_growing(self):
        self.assertIsNone(dw.days_until_full(self.line(0, 6), 100 * GB, 200 * GB))
        self.assertIsNone(dw.days_until_full(self.line(-3, 6), 82 * GB, 200 * GB))

    def test_needs_enough_data(self):
        self.assertIsNone(dw.days_until_full([(NOW, 1.0), (NOW + 100, 2.0)], 2.0, 100.0))
        short = [(NOW + i * 600, float(i)) for i in range(5)]  # 40 minutes
        self.assertIsNone(dw.days_until_full(short, 4.0, 100.0))

    def test_identical_timestamps(self):
        self.assertIsNone(dw.days_until_full([(NOW, 1.0)] * 5, 1.0, 100.0))

    def test_already_full_is_zero(self):
        self.assertEqual(dw.days_until_full(self.line(5, 6), 200 * GB, 200 * GB), 0.0)

    def test_noisy_but_rising(self):
        pts = [(NOW - (8 - i) * DAY, (100 + 4 * i + (1 if i % 2 else -1)) * GB) for i in range(9)]
        left = dw.days_until_full(pts, 132 * GB, 200 * GB)
        self.assertTrue(14 < left < 20)


class HistoryTests(Base):
    def setUp(self):
        super().setUp()
        self.hist = os.path.join(self.d, "history.jsonl")

    def seed(self, key, per_day_gb, days, now=NOW, start_gb=50):
        for i in range(days + 1):
            dw.append_history(self.hist, key, now - (days - i) * DAY, (start_gb + per_day_gb * i) * GB)

    def test_roundtrip_and_filtering(self):
        dw.append_history(self.hist, "a", NOW - 100, 5)
        dw.append_history(self.hist, "b", NOW - 50, 6)
        dw.append_history(self.hist, "a", NOW - 40 * DAY, 7)
        self.assertEqual(dw.load_history(self.hist, "a", NOW - 14 * DAY), [(NOW - 100, 5.0)])

    def test_garbage_lines_are_skipped(self):
        with open(self.hist, "w") as fh:
            fh.write('not json\n{"k": "a"}\n[1,2]\n')
        dw.append_history(self.hist, "a", NOW, 1)
        self.assertEqual(dw.load_history(self.hist, "a", 0), [(NOW, 1.0)])

    def test_missing_file(self):
        self.assertEqual(dw.load_history(os.path.join(self.d, "nope"), "a", 0), [])

    def test_history_file_is_trimmed(self):
        for i in range(dw.MAX_HISTORY_LINES + 10):
            dw.append_history(self.hist, "k", NOW + i, i)
        with open(self.hist) as fh:
            n = len(fh.readlines())
        self.assertLessEqual(n, dw.MAX_HISTORY_LINES)
        self.assertEqual([x for x in os.listdir(self.d) if x.startswith(".diskwatch-")], [])
        self.assertEqual(dw.load_history(self.hist, "k", 0)[-1][1], float(dw.MAX_HISTORY_LINES + 9))

    def test_forecast_warns_before_the_disk_is_full(self):
        key = os.path.realpath(self.d)
        self.seed(key, 5, 6)  # 5 GB/day from 50 to 80 GB, current usage 80 GB of 100 GB
        r = self.check(usage_fn=fake_usage(80, 20), history=self.hist)
        self.assertEqual(r["level"], "WARN")  # only 80% used but ~4 days left
        self.assertAlmostEqual(r["days_left"], 4.0, places=0)

    def test_forecast_critical_when_very_close(self):
        key = os.path.realpath(self.d)
        self.seed(key, 10, 5)
        r = self.check(usage_fn=fake_usage(60, 15), history=self.hist)  # 80%? no: 60/75 = 80%, 1.5 days left
        self.assertEqual(r["level"], "CRIT")

    def test_slow_growth_stays_ok(self):
        key = os.path.realpath(self.d)
        self.seed(key, 0.1, 6, start_gb=40)
        r = self.check(usage_fn=fake_usage(40.6, 59.4), history=self.hist)
        self.assertEqual(r["level"], "OK")
        self.assertGreater(r["days_left"], 100)

    def test_first_runs_explain_they_are_collecting(self):
        r = self.check(history=self.hist)
        self.assertEqual(r["days_left"], None)
        self.assertTrue(any("collecting history" in n for n in r["notes"]))
        self.assertEqual(len(dw.load_history(self.hist, os.path.realpath(self.d), 0)), 1)

    def test_no_history_file_is_written_without_the_option(self):
        self.check()
        self.assertFalse(os.path.exists(self.hist))

    def test_each_path_has_its_own_series(self):
        self.seed("/other/mount", 50, 5)
        r = self.check(history=self.hist)
        self.assertIsNone(r["days_left"])


class TopTests(Base):
    def write(self, rel, size):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(b"x" * size)

    def test_ranking(self):
        self.write("big/a.bin", 300_000)
        self.write("big/sub/b.bin", 300_000)
        self.write("small.txt", 10)
        self.write("medium/c.bin", 100_000)
        items, complete = dw.top_items(self.d, 3)
        self.assertEqual([i[0] for i in items], ["big", "medium", "small.txt"])
        self.assertEqual([i[2] for i in items], ["dir", "dir", "file"])
        self.assertTrue(complete)
        self.assertGreaterEqual(items[0][1], 600_000)

    def test_count_limit(self):
        for n in range(5):
            self.write("f%d" % n, 1000 * (n + 1))
        self.assertEqual(len(dw.top_items(self.d, 2)[0]), 2)

    def test_symlinks_are_not_followed(self):
        with tempfile.TemporaryDirectory() as other:
            with open(os.path.join(other, "huge.bin"), "wb") as fh:
                fh.write(b"x" * 500_000)
            os.symlink(other, os.path.join(self.d, "link-to-dir"))
            os.symlink(os.path.join(other, "huge.bin"), os.path.join(self.d, "link-to-file"))
            self.write("real.txt", 10)
            self.assertEqual([i[0] for i in dw.top_items(self.d, 10)[0]], ["real.txt"])

    def test_timeout_marks_result_incomplete(self):
        for n in range(30):
            self.write("d%d/f.bin" % n, 100)
        items, complete = dw.top_items(self.d, 5, seconds=-1)
        self.assertFalse(complete)

    def test_unreadable_folders_are_skipped(self):
        self.write("ok/a.bin", 1000)
        locked = os.path.join(self.d, "locked")
        os.makedirs(locked)
        self.write("locked/secret.bin", 1000)
        os.chmod(locked, 0)
        try:
            items, _ = dw.top_items(self.d, 5)
            self.assertIn("ok", [i[0] for i in items])
        finally:
            os.chmod(locked, 0o700)


def run_main(*argv, usage_fn=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = dw.main(list(argv), usage_fn=usage_fn or fake_usage())
    return code, out.getvalue(), err.getvalue()


class CliTests(Base):
    def test_ok_exit_zero(self):
        code, out, _ = run_main(self.d)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("OK"))
        self.assertIn("50.0%", out)
        self.assertIn("inodes 10.0%", out)

    def test_warning_exit_one(self):
        code, out, _ = run_main(self.d, usage_fn=fake_usage(92, 8))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("CRIT"))

    def test_json(self):
        code, out, _ = run_main(self.d, "--json", usage_fn=fake_usage(85, 15))
        data = json.loads(out)
        self.assertEqual((code, data["filesystems"][0]["level"], data["top"]), (1, "WARN", None))

    def test_top_option(self):
        with open(os.path.join(self.d, "f.bin"), "wb") as fh:
            fh.write(b"x" * 5000)
        code, out, _ = run_main(self.d, "--top", "3")
        self.assertIn("Biggest items in", out)
        self.assertIn("f.bin", out)

    def test_top_dir_json(self):
        os.makedirs(os.path.join(self.d, "sub"))
        with open(os.path.join(self.d, "sub", "f.bin"), "wb") as fh:
            fh.write(b"x" * 5000)
        _, out, _ = run_main(self.d, "--top", "2", "--top-dir", self.d, "--json")
        top = json.loads(out)["top"]
        self.assertEqual((top["items"][0]["name"], top["items"][0]["kind"]), ("sub", "dir"))

    def test_history_option_writes_samples(self):
        hist = os.path.join(self.d, "h.jsonl")
        run_main(self.d, "--history", hist)
        run_main(self.d, "--history", hist)
        with open(hist) as fh:
            self.assertEqual(len(fh.readlines()), 2)

    def test_bad_thresholds(self):
        for argv in (["--warn", "95", "--crit", "90"], ["--warn", "0"], ["--crit", "101"]):
            self.assertEqual(run_main(self.d, *argv)[0], 2, argv)

    def test_missing_path(self):
        code, _, err = run_main("/nonexistent/path")
        self.assertEqual(code, 2)
        self.assertIn("no such path", err)

    def test_top_on_missing_folder(self):
        self.assertEqual(run_main(self.d, "--top", "3", "--top-dir", "/nonexistent")[0], 2)

    def test_default_paths_are_distinct_filesystems(self):
        paths = dw.default_paths()
        self.assertTrue(paths)
        devices = [os.stat(p).st_dev for p in paths]
        self.assertEqual(len(devices), len(set(devices)))

    def test_forecast_text(self):
        hist = os.path.join(self.d, "h.jsonl")
        key = os.path.realpath(self.d)
        now = time.time()
        for i in range(7):
            dw.append_history(hist, key, now - (6 - i) * DAY, (50 + 5 * i) * GB)
        code, out, _ = run_main(self.d, "--history", hist, usage_fn=fake_usage(80, 20))
        self.assertEqual(code, 1)
        self.assertIn("full in ~", out)


if __name__ == "__main__":
    unittest.main()
