import contextlib
import io
import json
import os
import random
import tempfile
import unittest

from graveyard import cli, engine, strategies


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


def walk(n, mu, sigma, seed):
    return engine.simulate(n, mu, sigma, random.Random(seed))


class StrategyTests(unittest.TestCase):
    def test_positions_never_use_future_prices(self):
        p = walk(600, 0.0, 0.01, 1)
        cut = 400
        q = p[:cut + 1] + [x * 3 for x in p[cut + 1:]]  # change only the future
        for name, (fn, _) in strategies.REGISTRY.items():
            self.assertEqual(fn(p)[:cut + 1], fn(q)[:cut + 1], name)

    def test_positions_are_long_or_flat(self):
        p = walk(500, 0.0, 0.01, 2)
        for name, (fn, _) in strategies.REGISTRY.items():
            pos = fn(p)
            self.assertEqual(len(pos), len(p), name)
            self.assertTrue(set(pos) <= {0, 1}, name)

    def test_sma_cross_on_rising_prices_is_long(self):
        p = [100 + i for i in range(400)]
        pos = strategies.sma_cross(p)
        self.assertEqual(pos[:199], [0] * 199)
        self.assertEqual(set(pos[200:]), {1})

    def test_breakout_enters_on_new_high_and_exits_on_low(self):
        p = [100.0] * 60 + [101.0] + [102.0] * 5 + [90.0] * 5
        pos = strategies.breakout(p)
        self.assertEqual(pos[60], 1)
        self.assertEqual(pos[-1], 0)

    def test_rsi_on_falling_then_rising(self):
        p = [100 - i for i in range(30)] + [70 + 2 * i for i in range(30)]
        pos = strategies.rsi_reversion(p)
        self.assertEqual(max(pos), 1)
        self.assertEqual(pos[0], 0)


class EngineTests(unittest.TestCase):
    def test_position_earns_next_return_not_current(self):
        prices = [100.0, 110.0, 110.0]
        pos = [0, 1, 1]  # decided at t=1 after the jump: must NOT earn the 10%
        rets, _ = engine.backtest(prices, pos, 0.0)
        self.assertEqual(rets[0], 0.0)
        self.assertEqual(rets[1], 0.0)

    def test_cost_charged_on_each_turn(self):
        prices = [100.0, 100.0, 100.0, 100.0, 100.0]
        pos = [1, 0, 1, 0, 0]
        rets, turn = engine.backtest(prices, pos, 10.0)
        self.assertAlmostEqual(turn, 4.0)  # in, out, in, out
        self.assertAlmostEqual(sum(rets), -4 * 0.001)

    def test_simulate_is_seeded(self):
        self.assertEqual(walk(50, 0, 0.01, 5), walk(50, 0, 0.01, 5))
        self.assertNotEqual(walk(50, 0, 0.01, 5), walk(50, 0, 0.01, 6))

    def test_null_run_reproducible_and_false_positive_rate_sane(self):
        a = engine.summarise(engine.null_run(60, 500, 0.0, 0.01, 5.0, "x"))
        b = engine.summarise(engine.null_run(60, 500, 0.0, 0.01, 5.0, "x"))
        self.assertEqual(a, b)
        for r in a:
            self.assertLessEqual(r["false_positive_net"], 0.2, r["name"])

    def test_costs_never_raise_sharpe(self):
        p = walk(800, 0.0003, 0.01, 7)
        for name, r in engine.evaluate(p, 20.0).items():
            self.assertLessEqual(r["net_sharpe"], r["gross_sharpe"] + 1e-12, name)

    def test_percentile(self):
        self.assertEqual(engine.percentile([1, 2, 3], 0.5), 2)
        self.assertEqual(engine.percentile([1, 2, 3, 4], 0.0), 1)
        self.assertEqual(engine.percentile([1, 2, 3, 4], 1.0), 4)

    def test_check_flags_trend_but_not_noise(self):
        trend = walk(900, 0.002, 0.01, 11)
        res = engine.check(trend, 150, 5.0, "s")
        by = {r["name"]: r for r in res["rows"]}
        self.assertLessEqual(by["sma_cross_50_200"]["p_value"], by["sma_cross_50_200"]["bonferroni_alpha"])
        noise = walk(900, 0.0, 0.01, 12)
        res = engine.check(noise, 150, 5.0, "s")
        for r in res["rows"]:
            if r["name"] != "buy_hold":
                self.assertGreater(r["p_value"], r["bonferroni_alpha"], r["name"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.csv = os.path.join(self.dir.name, "p.csv")
        with open(self.csv, "w") as fh:
            fh.write("date,close\n")
            for i, v in enumerate(walk(500, 0.0, 0.01, 3)):
                fh.write("%d,%.4f\n" % (i, v))

    def test_list(self):
        code, out, _ = run_cli(["list"])
        self.assertEqual(code, 0)
        self.assertIn("sma_cross_50_200", out)

    def test_run_formats(self):
        for fmt, needle in (("text", "random-walk paths"), ("md", "## sma_cross_50_200")):
            code, out, _ = run_cli(["run", "--paths", "10", "--days", "400", "--format", fmt])
            self.assertEqual(code, 0)
            self.assertIn(needle, out)
        code, out, _ = run_cli(["run", "--paths", "10", "--days", "400", "--format", "json"])
        self.assertEqual(len(json.loads(out)), len(strategies.REGISTRY))

    def test_check(self):
        code, out, _ = run_cli(["check", self.csv, "--paths", "20"])
        self.assertEqual(code, 0)
        self.assertIn("p-value", out)

    def test_errors(self):
        self.assertEqual(run_cli(["check", self.csv + ".x"])[0], 2)
        self.assertEqual(run_cli(["check", self.csv, "--col", "nope"])[0], 2)
        self.assertEqual(run_cli(["run", "--paths", "2"])[0], 2)
        self.assertEqual(run_cli(["run", "--days", "10"])[0], 2)
        self.assertEqual(run_cli(["run", "--sigma", "0"])[0], 2)
        self.assertEqual(run_cli(["run", "--cost-bps", "-1"])[0], 2)
        with open(self.csv, "w") as fh:
            fh.write("close\n" + "100\n" * 299)
        self.assertEqual(run_cli(["check", self.csv, "--paths", "20"])[0], 2)
        with open(self.csv, "w") as fh:
            fh.write("close\n" + "100\n" * 400 + "-5\n")
        self.assertEqual(run_cli(["check", self.csv, "--paths", "20"])[0], 2)


if __name__ == "__main__":
    unittest.main()
