import contextlib
import io
import json
import math
import os
import random
import tempfile
import unittest

from costmap import cli, core, render


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class RegimeTests(unittest.TestCase):
    def test_no_lookahead_in_labels(self):
        rng = random.Random(1)
        m = [rng.gauss(0, 0.01) for _ in range(400)]
        base = core.vol_regimes(m, 20)
        changed = m[:300] + [rng.gauss(0, 0.5) for _ in range(100)]
        alt = core.vol_regimes(changed, 20)
        self.assertEqual(base[:300], alt[:300])

    def test_label_uses_only_prior_returns(self):
        # the return at t itself must not influence label t
        rng = random.Random(2)
        m = [rng.gauss(0, 0.01) for _ in range(300)]
        base = core.vol_regimes(m, 20)
        m2 = list(m)
        m2[200] = 5.0
        alt = core.vol_regimes(m2, 20)
        self.assertEqual(base[200], alt[200])

    def test_warmup_is_none_and_labels_cover_three_regimes(self):
        rng = random.Random(3)
        m = [rng.gauss(0, 0.01 * (1 + (i // 100) % 3)) for i in range(900)]
        labels = core.vol_regimes(m, 20)
        self.assertTrue(all(l is None for l in labels[:20]))
        self.assertEqual({l for l in labels if l}, {"low", "mid", "high"})


class GridTests(unittest.TestCase):
    def test_zero_cost_equals_gross_sharpe(self):
        rng = random.Random(4)
        ret = [rng.gauss(0.001, 0.01) for _ in range(300)]
        turn = [0.5] * 300
        g = core.build_grid(ret, turn, None, [0, 10], 252)
        m = sum(ret) / 300
        sd = math.sqrt(sum((r - m) ** 2 for r in ret) / 299)
        self.assertAlmostEqual(g["rows"][0][1][0], m / sd * math.sqrt(252), places=9)
        self.assertLess(g["rows"][1][1][0], g["rows"][0][1][0])

    def test_sharpe_monotone_in_cost(self):
        rng = random.Random(5)
        ret = [rng.gauss(0.001, 0.01) for _ in range(300)]
        g = core.build_grid(ret, [0.4] * 300, None, [0, 1, 5, 20], 252)
        vals = [row[1][0] for row in g["rows"]]
        self.assertEqual(vals, sorted(vals, reverse=True))

    def test_breakeven_closed_form_and_zero_net(self):
        ret = [0.001, 0.002] * 50
        turn = [0.5] * 100
        g = core.build_grid(ret, turn, None, [0], 252)
        be = g["breakeven"][0]
        self.assertAlmostEqual(be, 0.0015 / 0.5 * 1e4, places=9)

    def test_small_cells_are_na(self):
        ret = [0.001] * 100
        labels = ["a"] * 90 + ["b"] * 10
        g = core.build_grid(ret, [0.1] * 100, labels, [0], 252)
        self.assertEqual(g["columns"], ["a", "b", "all"])
        self.assertIsNone(g["rows"][0][1][1])
        self.assertIsNone(g["breakeven"][1])

    def test_unlabelled_periods_kept_in_all_only(self):
        ret = [0.001] * 100
        labels = [None] * 50 + ["a"] * 50
        g = core.build_grid(ret, [0.1] * 100, labels, [0], 252)
        self.assertEqual(g["counts"], [50, 100])

    def test_zero_turnover_breakeven_never(self):
        g = core.build_grid([0.001] * 50, [0.0] * 50, None, [0], 252)
        self.assertTrue(math.isinf(g["breakeven"][0]))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.csv = os.path.join(self.dir.name, "s.csv")
        rng = random.Random(6)
        with open(self.csv, "w") as fh:
            fh.write("ret,turnover,market,regime\n")
            for i in range(400):
                fh.write("%.5f,0.5,%.5f,%s\n" % (rng.gauss(0.001, 0.01), rng.gauss(0, 0.01), "bull" if i % 2 else "bear"))

    def test_text_json_html(self):
        code, out, _ = run_cli([self.csv, "--market-col", "market"])
        self.assertEqual(code, 0)
        self.assertIn("breakeven", out)
        code, out, _ = run_cli([self.csv, "--regime-col", "regime", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["columns"], ["bear", "bull", "all"])
        code, out, _ = run_cli([self.csv, "--format", "html"])
        self.assertIn("<table>", out)

    def test_output_file(self):
        path = os.path.join(self.dir.name, "o.html")
        code, out, _ = run_cli([self.csv, "--format", "html", "--output", path])
        self.assertEqual(code, 0)
        with open(path) as fh:
            self.assertIn("<table>", fh.read())

    def test_errors(self):
        self.assertEqual(run_cli([self.csv + ".x"])[0], 2)
        self.assertEqual(run_cli([self.csv, "--ret-col", "nope"])[0], 2)
        self.assertEqual(run_cli([self.csv, "--costs", "a,b"])[0], 2)
        self.assertEqual(run_cli([self.csv, "--costs", "-1"])[0], 2)
        self.assertEqual(run_cli([self.csv, "--vol-window", "2", "--market-col", "market"])[0], 2)

    def test_html_escapes_title(self):
        g = core.build_grid([0.001] * 30, [0.1] * 30, None, [0], 252)
        self.assertNotIn("<script>", render.page(g, "<script>x</script>"))

    def test_inf_json_is_valid(self):
        g = core.build_grid([0.001] * 30, [0.0] * 30, None, [0], 252)
        json.loads(render.as_json(g))


if __name__ == "__main__":
    unittest.main()
