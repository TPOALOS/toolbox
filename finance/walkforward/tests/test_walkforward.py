import contextlib
import io
import json
import os
import random
import tempfile
import unittest

from walkforward import cli, core, data


def panel(n=800, k=10, edges=None, seed=1):
    rng = random.Random(seed)
    edges = edges or {}
    return [[rng.gauss(edges.get(j, 0.0), 0.01) for j in range(k)] for _ in range(n)]


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class WindowTests(unittest.TestCase):
    def test_windows_cover_every_period_after_training(self):
        w = core.windows(100, 30, 25)
        self.assertEqual(w, [(0, 30, 55), (25, 55, 80), (50, 80, 100)])

    def test_out_of_sample_length(self):
        oos, picks = core.walk(panel(100, 3), 30, 25)
        self.assertEqual(len(oos), 70)
        self.assertEqual(len(picks), 3)


class SelectionTests(unittest.TestCase):
    def test_picks_the_best_trailing_variant(self):
        d = [[0.0, 0.0, 0.0] for _ in range(40)]
        for t in range(20):
            d[t][2] = 0.01 if t % 2 else 0.02      # best in the training window
            d[t][0] = 0.001 if t % 2 else -0.001
        _oos, picks = core.walk(d, 20, 20, "mean")
        self.assertEqual(picks[0][1], 2)

    def test_no_lookahead_future_data_does_not_change_earlier_picks(self):
        d = panel(400, 6, seed=3)
        _o, base = core.walk(d, 100, 50)
        changed = [row[:] for row in d]
        for t in range(250, 400):
            changed[t] = [5.0 if j == 0 else -0.5 for j in range(6)]
        _o, alt = core.walk(changed, 100, 50)
        self.assertEqual(base[:3], alt[:3])           # windows chosen before t=250 are identical

    def test_oos_returns_are_the_chosen_variants(self):
        d = panel(200, 4, seed=4)
        oos, picks = core.walk(d, 50, 50)
        for (b, j, _s), start in zip(picks, range(0, 150, 50)):
            self.assertEqual(oos[start:start + 50], [d[t][j] for t in range(b, b + 50)])

    def test_switch_cost_only_when_the_pick_changes(self):
        d = [[0.0, 0.0] for _ in range(60)]
        for t in range(0, 20):
            d[t][0] = 0.01
        for t in range(20, 40):
            d[t][1] = 0.01
        oos, picks = core.walk(d, 20, 20, "mean", switch_cost=0.001)
        self.assertEqual([p[1] for p in picks], [0, 1])
        self.assertAlmostEqual(oos[20], d[40][1] - 0.001)
        self.assertAlmostEqual(sum(oos[1:20]), sum(d[t][0] for t in range(21, 40)))

    def test_metrics(self):
        self.assertAlmostEqual(core.score([0.1, 0.1], "total"), 0.21)
        self.assertAlmostEqual(core.score([0.1, 0.3], "mean"), 0.2)
        self.assertEqual(core.score([0.01, 0.01], "sharpe"), float("inf"))
        self.assertEqual(core.score([0.0, 0.0], "sharpe"), float("-inf"))


class BenchmarkTests(unittest.TestCase):
    def slow(self, d, train, test, cost, ppy, n, seed):
        rng = random.Random(seed)
        out = []
        for _ in range(n):
            r, _p = core.walk(d, train, test, "sharpe", cost, chooser=lambda s: rng.randrange(len(s)))
            out.append(core.sharpe(r, ppy))
        return sorted(out)

    def test_fast_benchmark_equals_the_slow_definition(self):
        d = panel(300, 5, seed=5)
        for cost in (0.0, 0.002):
            fast = core.random_benchmark(d, 60, 40, cost, 252, 50, 9)
            slow = self.slow(d, 60, 40, cost, 252, 50, 9)
            for a, b in zip(fast, slow):
                self.assertAlmostEqual(a, b, places=9)


class VerdictTests(unittest.TestCase):
    names = ["v%d" % i for i in range(10)]

    def test_false_positive_rate_on_noise_is_near_five_percent(self):
        # with no edge anywhere the p-value is uniform, so "adds value" should appear in about 5% of datasets
        hits = sum(core.analyse(self.names, panel(800, 10, seed=1000 + s), 200, 50, n_random=200)["verdict"]
                   == "SELECTION ADDS VALUE" for s in range(60))
        self.assertLessEqual(hits, 8)

    def test_strong_persistent_edge_is_found(self):
        for seed in range(10):
            r = core.analyse(self.names, panel(1200, 10, edges={2: 0.0025}, seed=500 + seed), 200, 50, n_random=200)
            self.assertEqual(r["verdict"], "SELECTION ADDS VALUE", seed)
            self.assertEqual(r["picks"][0][0], "v2")

    def test_moderate_edge_is_usually_found(self):
        hits = sum(core.analyse(self.names, panel(1200, 10, edges={2: 0.0015}, seed=600 + s), 200, 50, n_random=200)["verdict"]
                   == "SELECTION ADDS VALUE" for s in range(20))
        self.assertGreaterEqual(hits, 14)

    def test_hindsight_winner_reported(self):
        r = core.analyse(self.names, panel(600, 10, seed=8), 100, 50, n_random=200)
        self.assertIn(r["hindsight_best"], self.names)
        self.assertGreaterEqual(r["hindsight_best_full_sharpe"], r["equal_weight_sharpe"] - 5)

    def test_input_checks(self):
        with self.assertRaises(ValueError):
            core.analyse(self.names, panel(50, 10), 40, 20)
        with self.assertRaises(ValueError):
            core.analyse(self.names, panel(50, 10), 1, 5)
        with self.assertRaises(ValueError):
            core.analyse(self.names, panel(50, 10), 20, 5, metric="sortino")


class DataTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, text, name="r.csv"):
        p = os.path.join(self.dir.name, name)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def test_columns_dates_and_percent(self):
        p = self.write("date,a,b,note\n2024-01-01,1%,0.02,x\n2024-01-02,-0.5%,0.01,y\n")
        names, rows, labels, warnings = data.load(p)
        self.assertEqual(names, ["a", "b"])
        self.assertEqual(rows, [[0.01, 0.02], [-0.005, 0.01]])
        self.assertTrue(any("note" in w for w in warnings))

    def test_newest_first_is_reversed(self):
        p = self.write("date,a,b\n2024-01-03,3,30\n2024-01-02,2,20\n2024-01-01,1,10\n".replace("3,30", "0.03,0.3").replace("2,20", "0.02,0.2").replace("1,10", "0.01,0.1"))
        _n, rows, labels, warnings = data.load(p)
        self.assertEqual(labels, ["2024-01-01", "2024-01-02", "2024-01-03"])
        self.assertEqual(rows[0], [0.01, 0.1])
        self.assertTrue(any("newest first" in w for w in warnings))

    def test_unsorted_and_duplicate_dates_fail(self):
        with self.assertRaises(data.DataError):
            data.load(self.write("date,a,b\n2024-01-01,0,0\n2024-01-03,0,0\n2024-01-02,0,0\n"))
        with self.assertRaises(data.DataError):
            data.load(self.write("date,a,b\n2024-01-01,0,0\n2024-01-01,0,0\n"))

    def test_bad_inputs(self):
        with self.assertRaises(data.DataError):
            data.load(self.write("a\n0.1\n0.2\n"))                       # one variant
        with self.assertRaises(data.DataError):
            data.load(self.write("a,b\n100,101\n102,103\n".replace("100", "-1.5")))  # -150%
        with self.assertRaises(data.DataError):
            data.load(self.write("a,b\n0.1,0.2\n"), columns=["zz"])
        with self.assertRaises(data.DataError):
            data.load(self.write("a,b\n"))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "p.csv")
        rng = random.Random(11)
        with open(self.path, "w") as fh:
            fh.write("day,a,b,c\n")
            for t in range(400):
                fh.write("%d,%.5f,%.5f,%.5f\n" % (t, rng.gauss(0, 0.01), rng.gauss(0, 0.01), rng.gauss(0, 0.01)))

    def test_text_and_json(self):
        code, out, _ = run_cli(self.path, "--train", "100", "--test", "50", "--random", "200")
        self.assertEqual(code, 0)
        self.assertIn("Verdict:", out)
        code, out, _ = run_cli(self.path, "--train", "100", "--test", "50", "--random", "200", "--format", "json")
        d = json.loads(out)
        self.assertEqual(d["windows"], 6)
        self.assertEqual(sum(p["windows"] for p in d["picks"]), 6)

    def test_col_selection(self):
        _c, out, _ = run_cli(self.path, "--train", "100", "--test", "50", "--random", "200", "--col", "a", "--col", "b", "--format", "json")
        self.assertEqual(json.loads(out)["variants"], 2)

    def test_errors(self):
        for extra in (["--train", "390", "--test", "50"], ["--train", "100", "--test", "50", "--periods-per-year", "0"],
                      ["--train", "100", "--test", "50", "--random", "10"], ["--train", "100", "--test", "50", "--switch-cost-bps", "-1"]):
            self.assertEqual(run_cli(self.path, *extra)[0], 2, extra)
        self.assertEqual(run_cli(self.path + ".x", "--train", "10", "--test", "5")[0], 2)


if __name__ == "__main__":
    unittest.main()
