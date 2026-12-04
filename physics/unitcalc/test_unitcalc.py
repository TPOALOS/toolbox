import io
import json
import math
import unittest

import unitcalc as uc


def value(text):
    return uc.calculate(text)["value"]


class ConversionTests(unittest.TestCase):
    def test_everyday(self):
        self.assertAlmostEqual(value("72 km/h * 3 min in m"), 3600)
        self.assertAlmostEqual(value("100 mL in L"), 0.1)
        self.assertAlmostEqual(value("1 kWh in MJ"), 3.6)
        self.assertAlmostEqual(value("5 µm in nm"), 5000)
        self.assertAlmostEqual(value("5 μm to nm"), 5000)                 # the Greek letter mu too
        self.assertAlmostEqual(value("1 atm in Torr"), 760, places=9)              # exactly, by definition
        self.assertAlmostEqual(value("1 atm in mmHg"), 760, places=3)              # a conventional mmHg is a hair larger than a Torr
        self.assertAlmostEqual(value("1 mi in km"), 1.609344)
        self.assertAlmostEqual(value("3 h + 20 min in min"), 200)
        self.assertAlmostEqual(value("90 deg in rad"), math.pi / 2)

    def test_temperatures(self):
        self.assertAlmostEqual(value("25 degC in K"), 298.15)
        self.assertAlmostEqual(value("98.6 degF in degC"), 37)
        self.assertAlmostEqual(value("0 K in °F"), -459.67)
        with self.assertRaises(ValueError):
            value("-300 degC in K")
        with self.assertRaises(ValueError):
            value("2 * 25 degC")

    def test_side_by_side_before_division(self):
        self.assertAlmostEqual(value("4.18 kJ/kg K * 2 kg * 10 K in J"), 83600)
        self.assertEqual(uc.calculate("1 J/kg K")["unit"], "m^2 s^-2 K^-1")


class PhysicsTests(unittest.TestCase):
    def test_constants(self):
        self.assertAlmostEqual(1 / value("qe^2/(4 pi eps0 hbar c)"), 137.035999, places=5)
        self.assertAlmostEqual(value("planck c / 500 nm in eV"), 2.4796839, places=6)
        self.assertAlmostEqual(value("G 5.972e24 kg / (6371 km)^2"), 9.81997, places=4)
        self.assertAlmostEqual(value("1 au / c in min"), 8.316746, places=5)
        self.assertAlmostEqual(value("NA kB in J/mol K"), value("R in J/mol K"), places=9)

    def test_results_get_their_unit(self):
        r = uc.calculate("0.5 * 2 kg * (3 m/s)^2")
        self.assertEqual((r["value"], r["unit"], r["dimension"]), (9.0, "J", "energy"))
        self.assertEqual(uc.calculate("10 V / 2 ohm")["unit"], "A")
        self.assertEqual(uc.calculate("sqrt(2 g0 20 m)")["dimension"], "speed")
        self.assertEqual(uc.calculate("3 m / 4 m")["unit"], "")

    def test_dimension_mistakes(self):
        for bad, words in [("5 N + 3 kg", "force"), ("1 m in s", "length"), ("sin(2 m)", "pure number"), ("2 m^(1 s)", "pure number"),
                           ("sqrt(2 m)", "power"), ("3 h 20 min in min", "3 h + 20 min")]:
            with self.assertRaises(ValueError) as e:
                value(bad)
            self.assertIn(words, str(e.exception), bad)

    def test_unknown_and_broken(self):
        for bad in ["5 furlongs", "(1 + 2", "1 +", "1 / 0 m", "2 $ 3", ""]:
            with self.assertRaises(ValueError, msg=bad):
                value(bad)


class CliTests(unittest.TestCase):
    def test_output_and_codes(self):
        out = io.StringIO()
        self.assertEqual(uc.main(["72 km/h * 3 min in m"], out=out), 0)
        self.assertEqual(out.getvalue(), "3600 m   (length)\n")
        out = io.StringIO()
        uc.main(["--json", "1 N m"], out=out)
        self.assertEqual(json.loads(out.getvalue())["unit"], "J")
        self.assertEqual(uc.main(["5 N + 3 kg"], out=io.StringIO()), 2)
        out = io.StringIO()
        uc.main(["--constants"], out=out)
        self.assertIn("Planck constant", out.getvalue())
        out = io.StringIO()
        uc.main(["--digits", "3", "1 / 3"], out=out)
        self.assertEqual(out.getvalue(), "0.333\n")


if __name__ == "__main__":
    unittest.main()
