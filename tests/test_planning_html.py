import datetime as dt
import unittest
from decimal import Decimal

from pocketledger.demo import make_ledger
from pocketledger.htmlreport import bar_chart, build_report, hbars, line_chart
from pocketledger.parser import parse_text
from pocketledger.planning import (affordable_principal, compare_extra, growth, monthly_payment, schedule,
                                   years_to_independence)
from pocketledger.reports import Analyzer

D = dt.date
P = Decimal


class LoanTests(unittest.TestCase):
    def test_known_payment(self):
        # textbook: 200,000 at 6% for 30 years -> 1199.10
        self.assertEqual(monthly_payment(P(200000), P(6), 360, "USD"), P("1199.10"))

    def test_zero_rate(self):
        self.assertEqual(monthly_payment(P(1200), P(0), 12, "USD"), P("100.00"))

    def test_schedule_pays_off_exactly(self):
        s = schedule(P(10000), P("7.5"), 24, currency="USD")
        self.assertEqual(s.rows[-1].balance, 0)
        self.assertLessEqual(s.months, 24)
        self.assertEqual(sum(r.principal for r in s.rows), P(10000))

    def test_schedule_totals_consistent(self):
        s = schedule(P(5000), P(12), 12, currency="USD")
        self.assertEqual(s.total_paid, P(5000) + s.total_interest)
        self.assertEqual(s.total_interest, sum(r.interest for r in s.rows))

    def test_first_row_interest(self):
        s = schedule(P(1000), P(12), 12, currency="USD")
        self.assertEqual(s.rows[0].interest, P("10.00"))

    def test_balance_never_negative_and_decreasing(self):
        s = schedule(P(7777), P("9.9"), 37, currency="USD")
        bal = [r.balance for r in s.rows]
        self.assertTrue(all(b >= 0 for b in bal))
        self.assertEqual(bal, sorted(bal, reverse=True))

    def test_dates(self):
        s = schedule(P(1000), P(5), 3, start=D(2026, 1, 31), currency="USD")
        self.assertEqual([r.date for r in s.rows], [D(2026, 2, 28), D(2026, 3, 31), D(2026, 4, 30)])

    def test_extra_payments_shorten_and_save(self):
        c = compare_extra(P(100000), P(8), 120, P(200), "USD")
        self.assertGreater(c["months_saved"], 0)
        self.assertGreater(c["interest_saved"], 0)
        self.assertEqual(c["with_extra"].rows[-1].balance, 0)

    def test_huge_extra_single_payment(self):
        s = schedule(P(1000), P(10), 12, extra=P(5000), currency="USD")
        self.assertEqual(s.months, 1)
        self.assertEqual(s.rows[0].balance, 0)

    def test_affordability_inverts_payment(self):
        pay = monthly_payment(P(150000), P(5), 240, "USD")
        back = affordable_principal(pay, P(5), 240, "USD")
        self.assertLess(abs(back - P(150000)), P(5))

    def test_zero_decimal_currency(self):
        s = schedule(P(100000), P(3), 12, currency="JPY")
        self.assertEqual(s.payment, s.payment.to_integral_value())

    def test_validation(self):
        for args in ((P(0), P(5), 12), (P(100), P(5), 0), (P(100), P(-1), 12)):
            with self.assertRaises(ValueError):
                monthly_payment(*args)
        with self.assertRaises(ValueError):
            schedule(P(100), P(5), 5000)
        with self.assertRaises(ValueError):
            schedule(P(100), P(5), 12, extra=P(-1))
        with self.assertRaises(ValueError):
            affordable_principal(P(0), P(5), 12)


class GrowthTests(unittest.TestCase):
    def test_no_return_is_just_contributions(self):
        rows = growth(1000, 100, 0, 2)
        self.assertAlmostEqual(rows[1]["balance"], 1000 + 100 * 24)
        self.assertAlmostEqual(rows[1]["growth"], 0)

    def test_annual_rate_is_effective_rate(self):
        rows = growth(1000, 0, 10, 1)
        self.assertAlmostEqual(rows[0]["balance"], 1100, places=6)

    def test_inflation_reduces_real_balance(self):
        rows = growth(1000, 0, 10, 1, inflation_pct=10)
        self.assertAlmostEqual(rows[0]["real_balance"], 1000, places=6)

    def test_bad_years(self):
        for y in (0, 101):
            with self.assertRaises(ValueError):
                growth(1, 1, 5, y)


class IndependenceTests(unittest.TestCase):
    def test_already_there(self):
        r = years_to_independence(1_000_000, 40_000, 0, 5, 2, 4)
        self.assertTrue(r["reached"])
        self.assertEqual(r["years"], 0)
        self.assertAlmostEqual(r["target"], 1_000_000)

    def test_never(self):
        r = years_to_independence(0, 40_000, 0, 5)
        self.assertFalse(r["reached"])
        self.assertIsNone(r["years"])

    def test_real_return(self):
        r = years_to_independence(0, 10, 1, 10, 0)
        self.assertAlmostEqual(r["real_return"], 0.10)

    def test_more_saving_is_faster(self):
        slow = years_to_independence(10_000, 30_000, 5_000, 6)["years"]
        fast = years_to_independence(10_000, 30_000, 15_000, 6)["years"]
        self.assertLess(fast, slow)

    def test_validation(self):
        with self.assertRaises(ValueError):
            years_to_independence(0, 0, 1, 5)
        with self.assertRaises(ValueError):
            years_to_independence(0, 1, 1, 5, withdrawal_rate_pct=0)


class ChartTests(unittest.TestCase):
    def test_bar_chart_structure(self):
        svg = bar_chart(["Jan", "Feb"], [100, 200], [50, 300], "t")
        self.assertTrue(svg.startswith("<svg") and svg.endswith("</svg>"))
        self.assertEqual(svg.count("<rect"), 4)

    def test_bar_chart_all_zero(self):
        svg = bar_chart(["Jan"], [0], [0], "t")
        self.assertIn("<svg", svg)

    def test_line_chart_handles_single_and_negative_points(self):
        self.assertIn("<polyline", line_chart([("a", -5.0)], "t"))
        self.assertIn("<polyline", line_chart([("a", -5.0), ("b", 10.0), ("c", 3.0)], "t"))
        self.assertEqual(line_chart([], "t"), "")

    def test_hbars_empty(self):
        self.assertEqual(hbars([], "t"), "")

    def test_labels_escaped_in_svg(self):
        svg = hbars([("<script>alert(1)</script>", 5.0)], 't"><b')
        self.assertNotIn("<script>", svg)
        self.assertNotIn('"><b', svg)


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.today = D(2026, 10, 31)
        cls.html = build_report(Analyzer(parse_text(make_ledger()), None, cls.today))

    def test_is_self_contained(self):
        for bad in ("<script", "http://", "https://", "<link", "<img", "@import", "url("):
            self.assertNotIn(bad, self.html)
        self.assertIn("Content-Security-Policy", self.html)
        self.assertIn("default-src 'none'", self.html)

    def test_sections_present(self):
        for text in ("Net worth", "Income and spending by month", "Budgets", "Recurring charges", "Worth a look",
                     "Netflix", "not advice"):
            self.assertIn(text, self.html)

    def test_user_text_is_escaped(self):
        led = parse_text('2026-01-01 * "<img src=x onerror=alert(1)>" "<b>x</b>"\n  Expenses:A 5 USD\n  Assets:B\n'
                         '2026-01-02 * "<img src=x onerror=alert(1)>"\n  Expenses:A 5 USD\n  Assets:B\n'
                         '2026-01-03 * "<img src=x onerror=alert(1)>"\n  Expenses:A 5 USD\n  Assets:B\n')
        html = build_report(Analyzer(led, "USD", D(2026, 2, 1)), title="<u>t</u>")
        self.assertNotIn("<img", html)
        self.assertNotIn("<u>t", html)
        self.assertIn("&lt;u&gt;t", html)

    def test_empty_ledger_still_renders(self):
        html = build_report(Analyzer(parse_text(""), "USD", self.today))
        self.assertIn("<!doctype html>", html)

    def test_missing_rate_footnote(self):
        led = parse_text('2026-01-01 * "x"\n  Expenses:A 5 GBP\n  Assets:B\n')
        html = build_report(Analyzer(led, "TRY", D(2026, 2, 1)))
        self.assertIn("No exchange rate found for: GBP", html)

    def test_balanced_tags(self):
        from html.parser import HTMLParser

        class P(HTMLParser):
            void = {"meta", "br", "line", "rect", "circle", "polyline", "polygon"}

            def __init__(s):
                super().__init__()
                s.stack, s.bad = [], []

            def handle_starttag(s, tag, attrs):
                if tag not in s.void:
                    s.stack.append(tag)

            def handle_endtag(s, tag):
                if tag in s.void:
                    return
                if not s.stack or s.stack[-1] != tag:
                    s.bad.append(tag)
                else:
                    s.stack.pop()

        p = P()
        p.feed(self.html)
        self.assertEqual((p.stack, p.bad), ([], []))


if __name__ == "__main__":
    unittest.main()
