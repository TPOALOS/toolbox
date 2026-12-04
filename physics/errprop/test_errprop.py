import io
import json
import math
import unittest

import errprop as ep


class DerivativeTests(unittest.TestCase):
    def check(self, formula, values, h=1e-6):
        """Exact derivatives against central differences."""
        r = ep.propagate(formula, {k: (v, 0.1) for k, v in values.items()})
        for k in values:
            up, down = dict(values), dict(values)
            up[k] += h
            down[k] -= h
            f = lambda vs: ep.evaluate(ep.parse(formula), {n: ep.Dual(x) for n, x in vs.items()}).v
            numeric = (f(up) - f(down)) / (2 * h)
            self.assertAlmostEqual(r["derivatives"][k], numeric, delta=1e-5 * max(1, abs(numeric)), msg=(formula, k))

    def test_many_formulas(self):
        self.check("4*pi^2*L/T^2", {"L": 1.2, "T": 2.2})
        self.check("sqrt(x^2 + y^2)", {"x": 3, "y": 4})
        self.check("m*g*h + 0.5*m*v**2", {"m": 2, "g": 9.81, "h": 1.5, "v": 3})
        self.check("exp(-t/tau)*sin(w*t)", {"t": 0.7, "tau": 2.0, "w": 5.0})
        self.check("ln(a)/log(b) - atan(c) + acos(d) * asin(d)", {"a": 3, "b": 50, "c": 0.4, "d": 0.3})
        self.check("x^y", {"x": 2.5, "y": 1.7})
        self.check("(x - y) / (x + y)", {"x": 5, "y": 2})


class PropagationTests(unittest.TestCase):
    def test_pendulum(self):
        r = ep.propagate("4*pi^2*L/T^2", {"L": (1.20, 0.01), "T": (2.20, 0.02)})
        rel = math.sqrt((0.01 / 1.20) ** 2 + (2 * 0.02 / 2.20) ** 2)
        self.assertAlmostEqual(r["value"], 4 * math.pi ** 2 * 1.2 / 2.2 ** 2)
        self.assertAlmostEqual(r["sigma"], r["value"] * rel)
        self.assertAlmostEqual(r["share"]["L"] + r["share"]["T"], 1)
        self.assertGreater(r["share"]["T"], r["share"]["L"])

    def test_sum_and_constants(self):
        r = ep.propagate("a + b + 3", {"a": (1, 0.3), "b": (2, 0.4)})
        self.assertAlmostEqual(r["sigma"], 0.5)
        self.assertEqual(ep.propagate("2*pi", {})["sigma"], 0)

    def test_monte_carlo_agrees_for_small_uncertainties(self):
        m = {"L": (1.20, 0.01), "T": (2.20, 0.02)}
        r = ep.propagate("4*pi^2*L/T^2", m)
        mean, sd, n = ep.monte_carlo("4*pi^2*L/T^2", m, 20000)
        self.assertAlmostEqual(mean, r["value"], delta=0.01)
        self.assertAlmostEqual(sd, r["sigma"], delta=0.01)

    def test_bad_formulas(self):
        for f, m in [("x +", {}), ("__import__('os')", {}), ("x.real", {"x": (1, 0)}), ("y*2", {}), ("foo(2)", {}), ("1/(x-1)", {"x": (1, 0.1)}),
                     ("sqrt(x)", {"x": (-1, 0.1)}), ("x**0.5", {"x": (-4, 0.1)}), ("[1]", {})]:
            with self.assertRaises(ValueError, msg=f):
                ep.propagate(f, m)


class InputTests(unittest.TestCase):
    def test_measurements(self):
        self.assertEqual(ep.measurement("1.20+-0.01"), (1.20, 0.01))
        self.assertEqual(ep.measurement("1.20 ± 0.01"), (1.20, 0.01))
        self.assertEqual(ep.measurement("1,20±0,01"), (1.20, 0.01))
        self.assertEqual(ep.measurement("-3e2+/-5"), (-300.0, 5.0))
        self.assertAlmostEqual(ep.measurement("200±2%")[1], 4.0)
        self.assertEqual(ep.measurement("9.81"), (9.81, 0.0))
        v, s = ep.measurement("1.234(5)")
        self.assertAlmostEqual(v, 1.234)
        self.assertAlmostEqual(s, 0.005)
        with self.assertRaises(ValueError):
            ep.measurement("about one")


class RoundingTests(unittest.TestCase):
    def test_the_pdg_rule(self):
        cases = {0.0196: ("9.810", "0.020"), 0.0354: ("9.810", "0.035"), 0.0355: ("9.81", "0.04"), 0.0949: ("9.81", "0.09"),
                 0.0951: ("9.81", "0.10"), 0.996: ("9.8", "1.0"), 12.3: ("10", "12"), 0.00123: ("9.8100", "0.0012")}
        for sigma, want in cases.items():
            self.assertEqual(ep.round_result(9.81, sigma), want, sigma)
        self.assertEqual(ep.round_result(9.81, 0)[1], "0")

    def test_latex(self):
        self.assertEqual(ep.latex("g", 9.788, 0.1958, "m s^{-2}"), "g = (9.79 \\pm 0.20)\\,\\mathrm{m\\,s^{-2}}")


class CliTests(unittest.TestCase):
    def test_output_and_codes(self):
        out = io.StringIO()
        self.assertEqual(ep.main(["4*pi^2*L/T^2", "L=1.20+-0.01", "T=2.20+-0.02", "--name", "g"], out=out), 0)
        self.assertTrue(out.getvalue().startswith("g = 9.79 ± 0.20"))
        out = io.StringIO()
        ep.main(["a*b", "a=2+-0.1", "b=3", "--json"], out=out)
        r = json.loads(out.getvalue())
        self.assertEqual((r["rounded"], r["share"]["a"]), ({"value": "6.00", "sigma": "0.30"}, 1.0))   # 0.30: the first digits are 300, two are kept
        self.assertEqual(ep.main(["a*b", "a=2+-0.1"], out=io.StringIO()), 2)
        self.assertEqual(ep.main(["a", "a:2"], out=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
