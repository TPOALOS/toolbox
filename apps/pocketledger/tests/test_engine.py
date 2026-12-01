import datetime as dt
import unittest
from decimal import Decimal

from pocketledger.engine import (Inventory, PriceBook, add_months, balances, month_end, month_start,
                                 months_between, sum_prefix, to_currency, under)
from pocketledger.model import Price
from pocketledger.parser import parse_text
from pocketledger.validate import validate
from tests.helpers import SMALL, TODAY, small_ledger

D = dt.date


class PriceBookTests(unittest.TestCase):
    def setUp(self):
        self.pb = PriceBook([Price(D(2026, 1, 1), "USD", Decimal("30"), "TRY"),
                             Price(D(2026, 2, 1), "USD", Decimal("33"), "TRY"),
                             Price(D(2026, 1, 1), "EUR", Decimal("1.1"), "USD")])

    def test_direct_latest_not_after_date(self):
        self.assertEqual(self.pb.rate("USD", "TRY", D(2026, 1, 31)), Decimal("30"))
        self.assertEqual(self.pb.rate("USD", "TRY", D(2026, 2, 1)), Decimal("33"))
        self.assertEqual(self.pb.rate("USD", "TRY", D(2026, 6, 1)), Decimal("33"))

    def test_no_lookahead(self):
        self.assertIsNone(self.pb.rate("USD", "TRY", D(2025, 12, 31)))

    def test_inverse(self):
        self.assertEqual(self.pb.rate("TRY", "USD", D(2026, 1, 5)), Decimal(1) / Decimal(30))

    def test_triangulation(self):
        self.assertEqual(self.pb.rate("EUR", "TRY", D(2026, 1, 5)), Decimal("1.1") * Decimal("30"))
        self.assertEqual(self.pb.rate("EUR", "TRY", D(2026, 2, 5)), Decimal("1.1") * Decimal("33"))

    def test_same_currency(self):
        self.assertEqual(self.pb.rate("GBP", "GBP", D(2026, 1, 1)), Decimal(1))

    def test_unknown_pair(self):
        self.assertIsNone(self.pb.rate("GBP", "TRY", D(2026, 3, 1)))

    def test_convert(self):
        self.assertEqual(self.pb.convert(Decimal(10), "USD", "TRY", D(2026, 2, 2)), Decimal(330))
        self.assertIsNone(self.pb.convert(Decimal(10), "GBP", "TRY", D(2026, 2, 2)))

    def test_inverse_edge_with_late_start_not_used_early(self):
        pb = PriceBook([Price(D(2026, 5, 1), "USD", Decimal("2"), "EUR")])
        self.assertIsNone(pb.rate("EUR", "USD", D(2026, 4, 1)))
        self.assertEqual(pb.rate("EUR", "USD", D(2026, 5, 1)), Decimal("0.5"))


class InventoryTests(unittest.TestCase):
    def test_add_merge_nonzero(self):
        a = Inventory()
        a.add("USD", Decimal(5))
        a.add("USD", Decimal(-5))
        a.add("EUR", Decimal(1))
        self.assertEqual(dict(a.nonzero()), {"EUR": Decimal(1)})
        b = Inventory({"EUR": Decimal(2)})
        b.merge(a, sign=-1)
        self.assertEqual(b["EUR"], Decimal(1))


class BalanceTests(unittest.TestCase):
    def test_balances_as_of(self):
        b = balances(small_ledger(), as_of=D(2026, 1, 4))
        self.assertEqual(b["Assets:Bank"], {"TRY": Decimal("6000.00")})
        self.assertNotIn("Expenses:Food", b)

    def test_balances_full(self):
        b = balances(small_ledger(), as_of=TODAY)
        self.assertEqual(b["Assets:Bank"]["TRY"], Decimal("1500.00"))  # 1000+5000-1500-3000
        self.assertEqual(b["Assets:Usd"]["USD"], Decimal("100.00"))
        self.assertEqual(b["Liabilities:Card"]["TRY"], Decimal("-200.00"))

    def test_before_is_exclusive(self):
        b = balances(small_ledger(), before=D(2026, 1, 5))
        self.assertNotIn("Expenses:Food", b)
        b = balances(small_ledger(), before=D(2026, 1, 6))
        self.assertIn("Expenses:Food", b)

    def test_start_filter(self):
        b = balances(small_ledger(), start=D(2026, 1, 10), as_of=TODAY)
        self.assertEqual(b["Expenses:Rent"]["TRY"], Decimal("1500.00"))
        self.assertNotIn("Expenses:Food", b)

    def test_all_postings_sum_to_zero_per_currency(self):
        total = Inventory()
        for inv in balances(small_ledger()).values():
            total.merge(inv)
        # the USD purchase is priced in TRY: its 100 USD of units are balanced by -3000 TRY
        self.assertEqual(total["TRY"], Decimal("-3000.00"))
        self.assertEqual(total["USD"], Decimal("100.00"))

    def test_under_and_sum_prefix(self):
        self.assertTrue(under("Assets:Bank:X", "Assets:Bank"))
        self.assertFalse(under("Assets:Bankrupt", "Assets:Bank"))
        b = {"Assets:Bank:A": Inventory({"USD": Decimal(1)}), "Assets:Bank:B": Inventory({"USD": Decimal(2)}),
             "Assets:Other": Inventory({"USD": Decimal(9)})}
        self.assertEqual(sum_prefix(b, "Assets:Bank"), {"USD": Decimal(3)})

    def test_to_currency_and_missing(self):
        pb = PriceBook(small_ledger().prices)
        inv = Inventory({"TRY": Decimal(100), "USD": Decimal(2), "GBP": Decimal(5)})
        total, missing = to_currency(inv, "TRY", pb, D(2026, 1, 10))
        self.assertEqual(total, Decimal(160))
        self.assertEqual(missing, ["GBP"])


class DateHelperTests(unittest.TestCase):
    def test_add_months_clamps(self):
        self.assertEqual(add_months(D(2026, 1, 31), 1), D(2026, 2, 28))
        self.assertEqual(add_months(D(2024, 1, 31), 1), D(2024, 2, 29))
        self.assertEqual(add_months(D(2026, 11, 15), 3), D(2027, 2, 15))
        self.assertEqual(add_months(D(2026, 1, 15), -2), D(2025, 11, 15))

    def test_month_bounds(self):
        self.assertEqual(month_start(D(2026, 5, 17)), D(2026, 5, 1))
        self.assertEqual(month_end(D(2026, 2, 3)), D(2026, 2, 28))
        self.assertEqual(month_end(D(2026, 12, 31)), D(2026, 12, 31))

    def test_months_between(self):
        got = months_between(D(2025, 11, 20), D(2026, 2, 1))
        self.assertEqual(got, [D(2025, 11, 1), D(2025, 12, 1), D(2026, 1, 1), D(2026, 2, 1)])


def codes(text, today=None):
    return sorted(i.code for i in validate(parse_text(text), today))


class ValidationTests(unittest.TestCase):
    def test_small_ledger_is_clean(self):
        self.assertEqual(validate(small_ledger(), TODAY), [])

    def test_unbalanced(self):
        self.assertEqual(codes('2026-01-01 * "x"\n  Assets:A 5 USD\n  Assets:B -4 USD\n'), ["unbalanced"])

    def test_rounding_within_tolerance(self):
        self.assertEqual(codes('2026-01-01 * "x"\n  Assets:A 5.004 USD\n  Assets:B -5 USD\n'), [])

    def test_off_by_one_cent_is_an_error(self):
        self.assertEqual(codes('2026-01-01 * "x"\n  Assets:A 5.01 USD\n  Assets:B -5 USD\n'), ["unbalanced"])

    def test_unbalanced_by_currency(self):
        self.assertEqual(codes('2026-01-01 * "x"\n  Assets:A 5 USD\n  Assets:B -5 EUR\n'), ["unbalanced"])

    def test_two_elided(self):
        self.assertIn("elided", codes('2026-01-01 * "x"\n  Assets:A 5 USD\n  Assets:B\n  Assets:C\n'))

    def test_unopened_account_only_when_opens_exist(self):
        body = '2026-01-02 * "x"\n  Assets:A 5 USD\n  Equity:B -5 USD\n'
        self.assertEqual(codes(body), [])
        self.assertEqual(codes("2026-01-01 open Assets:A\n" + body), ["unopened"])

    def test_use_before_open(self):
        text = ("2026-03-01 open Assets:A\n2026-03-01 open Equity:B\n"
                '2026-01-02 * "x"\n  Assets:A 5 USD\n  Equity:B -5 USD\n')
        self.assertEqual(codes(text), ["before-open", "before-open"])

    def test_use_after_close(self):
        text = ("2026-01-01 open Assets:A\n2026-01-01 open Equity:B\n2026-01-31 close Assets:A\n"
                '2026-02-02 * "x"\n  Assets:A 5 USD\n  Equity:B -5 USD\n')
        self.assertEqual(codes(text), ["after-close"])

    def test_currency_restriction_warns(self):
        text = ("2026-01-01 open Assets:A USD\n2026-01-01 open Equity:B\n"
                '2026-01-02 * "x"\n  Assets:A 5 EUR\n  Equity:B -5 EUR\n')
        issues = validate(parse_text(text))
        self.assertEqual([(i.code, i.severity) for i in issues], [("currency", "warning")])

    def test_balance_assertion_passes(self):
        text = SMALL + "2026-02-01 balance Assets:Bank 1500.00 TRY\n"
        self.assertEqual(validate(parse_text(text), TODAY), [])

    def test_balance_assertion_fails(self):
        text = SMALL + "2026-02-01 balance Assets:Bank 1501.00 TRY\n"
        issues = validate(parse_text(text), TODAY)
        self.assertEqual([i.code for i in issues], ["balance"])
        self.assertIn("difference -1.00 TRY", issues[0].message)

    def test_balance_assertion_is_start_of_day(self):
        # the 10th transaction (rent) must NOT yet count on the morning of the 10th
        a = SMALL + "2026-01-10 balance Assets:Bank 6000.00 TRY\n"
        self.assertEqual(validate(parse_text(a), TODAY), [])
        b = SMALL + "2026-01-11 balance Assets:Bank 4500.00 TRY\n"
        self.assertEqual(validate(parse_text(b), TODAY), [])

    def test_balance_assertion_includes_subaccounts(self):
        text = (SMALL.replace("Assets:Bank   1000", "Assets:Bank:Sub   1000").replace("2026-01-01 open Assets:Bank TRY",
                "2026-01-01 open Assets:Bank:Sub TRY\n2026-01-01 open Assets:Bank TRY"))
        text = text.replace("  Assets:Bank   5000.00", "  Assets:Bank:Sub   5000.00")
        text += "2026-01-04 balance Assets:Bank 6000.00 TRY\n"
        self.assertEqual([i for i in validate(parse_text(text), TODAY) if i.code == "balance"], [])

    def test_balance_on_unopened(self):
        text = "2026-01-01 open Assets:A\n2026-02-01 balance Assets:Z 0 USD\n"
        self.assertEqual(codes(text), ["unopened"])

    def test_future_dated_warning(self):
        text = '2030-01-01 * "x"\n  Assets:A 5 USD\n  Equity:B -5 USD\n'
        self.assertEqual(codes(text, dt.date(2026, 1, 1)), ["future"])
        self.assertEqual(codes(text), [])

    def test_duplicates_are_info_not_error(self):
        one = '2026-01-01 * "Coffee"\n  Expenses:A 3 USD\n  Assets:B\n'
        issues = validate(parse_text(one * 2))
        self.assertEqual([(i.code, i.severity) for i in issues], [("duplicate", "info")])

    def test_parse_errors_included_and_sorted_first(self):
        text = 'garbage line\n2026-01-01 * "x"\n  Assets:A 5 USD\n  Assets:B -5 USD\n'
        issues = validate(parse_text(text))
        self.assertEqual(issues[0].severity, "error")

    def test_no_amounts_at_all(self):
        self.assertTrue(codes('2026-01-01 * "x"\n  Assets:A\n'))


if __name__ == "__main__":
    unittest.main()
