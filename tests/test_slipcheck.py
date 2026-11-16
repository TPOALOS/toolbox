import contextlib
import io
import json
import os
import random
import tempfile
import unittest

from slipcheck import cli, core


def write(path, rows, header="side,qty,price,ref_price,fee"):
    with open(path, "w") as fh:
        fh.write(header + "\n")
        for r in rows:
            fh.write(",".join(str(x) for x in r) + "\n")


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


def synthetic(n, true_bps, seed=1, fee_bps=0.0):
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        side = rng.choice(["buy", "sell"])
        ref = 100.0
        c = rng.gauss(true_bps, 2.0)
        price = ref * (1 + (1 if side == "buy" else -1) * c / 1e4)
        qty = rng.choice([10, 100, 1000])
        rows.append([side, qty, "%.6f" % price, ref, "%.6f" % (qty * price * fee_bps / 1e4)])
    return rows


class MathTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "f.csv")

    def test_buy_paying_up_is_positive_cost(self):
        write(self.path, [["buy", 10, 100.10, 100.0, 0]])
        f = core.load(self.path)[0]
        self.assertAlmostEqual(f["slip_bps"], 10.0, places=6)

    def test_sell_below_ref_is_positive_cost(self):
        write(self.path, [["sell", 10, 99.90, 100.0, 0]])
        self.assertAlmostEqual(core.load(self.path)[0]["slip_bps"], 10.0, places=6)

    def test_price_improvement_is_negative(self):
        write(self.path, [["buy", 10, 99.95, 100.0, 0], ["sell", 10, 100.05, 100.0, 0]])
        self.assertTrue(all(f["slip_bps"] < 0 for f in core.load(self.path)))

    def test_fee_bps(self):
        write(self.path, [["buy", 100, 50.0, 50.0, 2.5]])  # 2.5 on 5000 notional = 5 bps
        f = core.load(self.path)[0]
        self.assertAlmostEqual(f["fee_bps"], 5.0, places=9)
        self.assertAlmostEqual(f["cost_bps"], 5.0, places=9)

    def test_alias_columns_and_side_words(self):
        write(self.path, [["B", 1, 10.0, 10.0], ["short", 1, 10.0, 10.0]], header="action,quantity,fill_price,arrival")
        fills = core.load(self.path)
        self.assertEqual([f["sign"] for f in fills], [1, -1])
        self.assertFalse(fills[0]["has_fee"])

    def test_percentile_and_bootstrap_deterministic(self):
        self.assertEqual(core.percentile([1, 2, 3, 4, 5], 0.5), 3)
        v = [random.Random(1).gauss(5, 2) for _ in range(50)]
        self.assertEqual(core.bootstrap_ci(v, 300, 7), core.bootstrap_ci(v, 300, 7))

    def test_ci_contains_true_cost(self):
        write(self.path, synthetic(500, 4.0, seed=2))
        r = core.analyse(core.load(self.path), 4.0)
        self.assertLess(r["ci95_bps"][0], 4.0)
        self.assertGreater(r["ci95_bps"][1], 4.0)
        self.assertEqual(r["verdict"], "consistent")

    def test_verdicts(self):
        write(self.path, synthetic(500, 6.0, seed=3))
        fills = core.load(self.path)
        self.assertEqual(core.analyse(fills, 1.0)["verdict"], "optimistic")
        self.assertEqual(core.analyse(fills, 15.0)["verdict"], "conservative")
        self.assertNotIn("verdict", core.analyse(fills))

    def test_size_dependence_detected(self):
        rng = random.Random(4)
        rows = []
        for _ in range(600):
            qty = rng.choice([10, 100, 1000])
            c = rng.gauss(1.0 + qty / 100.0, 1.5)
            rows.append(["buy", qty, "%.6f" % (100 * (1 + c / 1e4)), 100.0, 0])
        write(self.path, rows)
        self.assertTrue(core.analyse(core.load(self.path))["size"]["size_dependent"])

    def test_no_size_dependence_when_flat(self):
        write(self.path, synthetic(600, 3.0, seed=5))
        self.assertFalse(core.analyse(core.load(self.path))["size"]["size_dependent"])

    def test_small_files_skip_buckets(self):
        write(self.path, synthetic(10, 3.0))
        self.assertIsNone(core.analyse(core.load(self.path))["size"])

    def test_single_fill_does_not_crash(self):
        write(self.path, [["buy", 1, 100.1, 100.0, 0]])
        r = core.analyse(core.load(self.path))
        self.assertEqual(r["ci95_bps"][0], r["ci95_bps"][1])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "f.csv")
        write(self.path, synthetic(300, 5.0, seed=6, fee_bps=2.0))

    def test_text_and_exit_codes(self):
        code, out, _ = run_cli([self.path, "--assumed-bps", "7"])
        self.assertEqual(code, 0)
        self.assertIn("all-in", out)
        self.assertEqual(run_cli([self.path, "--assumed-bps", "1"])[0], 1)

    def test_json(self):
        code, out, _ = run_cli([self.path, "--format", "json", "--assumed-bps", "7"])
        data = json.loads(out)
        self.assertEqual(data["fills"], 300)
        self.assertIn("suggested_cost_bps", data)

    def test_errors(self):
        self.assertEqual(run_cli([self.path + ".x"])[0], 2)
        self.assertEqual(run_cli([self.path, "--bootstrap", "5"])[0], 2)
        self.assertEqual(run_cli([self.path, "--assumed-bps", "-1"])[0], 2)
        write(self.path, [["hold", 1, 1, 1, 0]])
        self.assertEqual(run_cli([self.path])[0], 2)
        write(self.path, [["buy", -1, 1, 1, 0]])
        self.assertEqual(run_cli([self.path])[0], 2)
        write(self.path, [["buy", 1, 1, 1, -3]])
        self.assertEqual(run_cli([self.path])[0], 2)
        write(self.path, [[1, 2]], header="a,b")
        self.assertEqual(run_cli([self.path])[0], 2)


if __name__ == "__main__":
    unittest.main()
