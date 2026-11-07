import unittest

import riskcalc


class CalcTests(unittest.TestCase):
    def test_long_no_fees(self):
        r = riskcalc.calculate(10000, 1, 100, 95, fee_pct=0)
        self.assertEqual(r["side"], "long")
        self.assertEqual(r["risk_amount"], 100.0)
        self.assertAlmostEqual(r["size"], 20.0)
        self.assertEqual(r["position_value"], 2000.0)

    def test_short_inferred(self):
        r = riskcalc.calculate(10000, 1, 100, 105, fee_pct=0)
        self.assertEqual(r["side"], "short")
        self.assertAlmostEqual(r["size"], 20.0)

    def test_fees_reduce_size(self):
        no_fee = riskcalc.calculate(10000, 1, 100, 95, fee_pct=0)
        with_fee = riskcalc.calculate(10000, 1, 100, 95, fee_pct=0.1)
        self.assertLess(with_fee["size"], no_fee["size"])

    def test_loss_at_stop_equals_risk_amount(self):
        r = riskcalc.calculate(5000, 2, 50, 47, fee_pct=0.1)
        fee = (50 + 47) * 0.001
        loss = r["size"] * (3 + fee)
        self.assertAlmostEqual(loss, r["risk_amount"], places=6)

    def test_reward_risk(self):
        r = riskcalc.calculate(10000, 1, 100, 95, target=110, fee_pct=0)
        self.assertEqual(r["reward_risk"], 2.0)
        self.assertEqual(r["breakeven_win_rate_pct"], 33.3)
        self.assertEqual(r["reward_amount"], 200.0)

    def test_leverage_flag(self):
        r = riskcalc.calculate(1000, 5, 100, 99, fee_pct=0)
        self.assertGreater(r["leverage_needed"], 1)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            riskcalc.calculate(1000, 1, 100, 100)
        with self.assertRaises(ValueError):
            riskcalc.calculate(-1, 1, 100, 95)
        with self.assertRaises(ValueError):
            riskcalc.calculate(1000, 1, 100, 95, target=90)
        with self.assertRaises(ValueError):
            riskcalc.calculate(1000, 150, 100, 95)

    def test_cli_error_code(self):
        self.assertEqual(
            riskcalc.main(["--balance", "1000", "--risk-pct", "1", "--entry", "100", "--stop", "100"]), 2
        )


if __name__ == "__main__":
    unittest.main()
