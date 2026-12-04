import io
import json
import math
import os
import random
import tempfile
import unittest

import fitlab as fl


class LinearTests(unittest.TestCase):
    def test_weighted_line_against_the_textbook_formulas(self):
        x = [1, 2, 3, 4, 5, 6]
        y = [2.1, 3.9, 6.2, 7.8, 10.1, 12.2]
        s = [0.1, 0.2, 0.1, 0.3, 0.2, 0.4]
        w = [1 / v ** 2 for v in s]
        S, Sx, Sy = sum(w), sum(wi * xi for wi, xi in zip(w, x)), sum(wi * yi for wi, yi in zip(w, y))
        Sxx, Sxy = sum(wi * xi * xi for wi, xi in zip(w, x)), sum(wi * xi * yi for wi, xi, yi in zip(w, x, y))
        D = S * Sxx - Sx ** 2
        r, _ = fl.fit(fl.MODELS["linear"], x, y, s)
        self.assertAlmostEqual(r["params"]["a"], (Sxx * Sy - Sx * Sxy) / D, places=10)
        self.assertAlmostEqual(r["params"]["b"], (S * Sxy - Sx * Sy) / D, places=10)
        self.assertAlmostEqual(r["errors"]["a"], math.sqrt(Sxx / D), places=10)
        self.assertAlmostEqual(r["errors"]["b"], math.sqrt(S / D), places=10)
        self.assertAlmostEqual(r["correlation"]["a,b"], -Sx / math.sqrt(S * Sxx), places=10)

    def test_without_uncertainties_the_scatter_counts(self):
        x = [0, 1, 2, 3, 4]
        y = [1.0, 3.1, 4.9, 7.2, 8.8]
        r, _ = fl.fit(fl.MODELS["linear"], x, y)
        n = len(x)
        mx = sum(x) / n
        b = r["params"]["b"]
        resid = [yi - r["params"]["a"] - b * xi for xi, yi in zip(x, y)]
        s2 = sum(v * v for v in resid) / (n - 2)
        self.assertAlmostEqual(r["errors"]["b"], math.sqrt(s2 / sum((xi - mx) ** 2 for xi in x)), places=10)
        self.assertNotIn("chi2", r)
        self.assertGreater(r["r2"], 0.99)

    def test_exact_polynomials(self):
        x = [-2, -1, 0, 1, 2, 3, 4]
        r, _ = fl.fit(fl.MODELS["poly3"], x, [1 - 2 * v + 0.5 * v ** 2 + 0.25 * v ** 3 for v in x])
        for k, want in zip(["c0", "c1", "c2", "c3"], [1, -2, 0.5, 0.25]):
            self.assertAlmostEqual(r["params"][k], want, places=9)
        r, _ = fl.fit(fl.MODELS["proportional"], [1, 2, 3], [2.5, 5.0, 7.5])
        self.assertAlmostEqual(r["params"]["b"], 2.5)

    def test_cannot_be_fitted(self):
        with self.assertRaises(ValueError):
            fl.fit(fl.MODELS["linear"], [2, 2, 2], [1, 2, 3])
        with self.assertRaises(ValueError):
            fl.fit(fl.MODELS["poly2"], [1, 2], [1, 2])
        with self.assertRaises(ValueError):
            fl.fit(fl.MODELS["linear"], [1, 2, 3], [1, 2, 3], [0.1, 0, 0.1])


class CurveTests(unittest.TestCase):
    def test_exp_and_power_find_the_true_values(self):
        x = [0, 5, 10, 15, 20, 30, 40, 60]
        r, _ = fl.fit(fl.MODELS["exp"], x, [800 * math.exp(-0.035 * v) for v in x], [1.0] * len(x))
        self.assertAlmostEqual(r["params"]["a"], 800, places=6)
        self.assertAlmostEqual(r["params"]["b"], -0.035, places=9)
        x = [0.5, 1, 2, 3, 5, 8]
        r, _ = fl.fit(fl.MODELS["power"], x, [2.0 * v ** 1.5 for v in x])
        self.assertAlmostEqual(r["params"]["a"], 2.0, places=8)
        self.assertAlmostEqual(r["params"]["b"], 1.5, places=8)
        with self.assertRaises(ValueError):
            fl.fit(fl.MODELS["power"], [0, 1, 2], [1, 2, 3])

    def test_noisy_decay_lies_within_its_errors(self):
        rnd = random.Random(3)
        x = list(range(0, 120, 10))
        n = [1000 * math.exp(-0.023 * t) for t in x]
        s = [math.sqrt(v) for v in n]
        y = [v + rnd.gauss(0, sv) for v, sv in zip(n, s)]
        r, _ = fl.fit(fl.MODELS["exp"], x, y, s)
        self.assertLess(abs(r["params"]["b"] + 0.023), 3 * r["errors"]["b"])
        self.assertTrue(0.001 < r["p_value"] < 0.999)


class StatisticsTests(unittest.TestCase):
    def test_chi2_probability(self):
        for chi2, dof, p in [(3.841459, 1, 0.05), (18.307038, 10, 0.05), (0.710723, 4, 0.95), (10.0, 10, 0.440493), (100.0, 80, 0.064570)]:
            self.assertAlmostEqual(fl.chi2_probability(chi2, dof), p, places=5, msg=(chi2, dof))
        self.assertEqual(fl.chi2_probability(0, 3), 1.0)

    def test_rounding(self):
        self.assertEqual(fl.round_pair(9.8312, 0.0612), ("9.83", "0.06"))
        self.assertEqual(fl.round_pair(1006.7, 21.9), ("1007", "22"))


class CliTests(unittest.TestCase):
    def test_semicolons_decimal_commas_and_a_plot(self):
        with tempfile.TemporaryDirectory() as d:
            path, plot = os.path.join(d, "data.csv"), os.path.join(d, "fit.svg")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("t;v;dv\n0,1;1,1;0,1\n0,2;2,1;0,1\n0,3;3,0;0,1\n0,4;4,1;0,1\n")
            out = io.StringIO()
            self.assertEqual(fl.main([path, "--x", "t", "--y", "v", "--yerr", "dv", "--plot", plot], out=out), 0)
            self.assertIn("v = a + b t", out.getvalue())
            with open(plot, encoding="utf-8") as fh:
                self.assertTrue(fh.read().startswith("<svg"))
            out = io.StringIO()
            self.assertEqual(fl.main([path, "--x", "1", "--y", "2", "--sigma", "0.1", "--json"], out=out), 0)
            self.assertTrue(json.loads(out.getvalue())["weighted"])
            self.assertEqual(fl.main([path, "--x", "nope", "--y", "v"], out=io.StringIO()), 2)
            self.assertEqual(fl.main([path, "--x", "t", "--y", "v", "--yerr", "dv", "--sigma", "1"], out=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
