import datetime as dt
import unittest
from decimal import Decimal

from pocketledger.demo import make_ledger
from pocketledger.parser import parse_text
from pocketledger.reports import Analyzer, account_tree
from pocketledger.engine import balances
from tests.helpers import TODAY, small_ledger

D = dt.date


def an(ledger=None, today=TODAY, cur=None):
    return Analyzer(ledger or small_ledger(), cur, today)


class StatementTests(unittest.TestCase):
    def test_income_statement(self):
        st = an().income_statement(D(2026, 1, 1), D(2026, 1, 31))
        self.assertEqual(st["total_income"], Decimal("5000.00"))
        self.assertEqual(st["total_expenses"], Decimal("1700.00"))
        self.assertEqual(st["net"], Decimal("3300.00"))
        self.assertEqual(st["savings_rate"], Decimal("3300") / Decimal("5000"))
        self.assertEqual(st["expenses"][0], ("Expenses:Rent", Decimal("1500.00")))

    def test_transfers_are_not_income_or_expense(self):
        st = an().income_statement(D(2026, 1, 1), D(2026, 1, 31))
        names = [a for a, _ in st["income"] + st["expenses"]]
        self.assertTrue(all(n.startswith(("Income", "Expenses")) for n in names))

    def test_period_bounds_inclusive(self):
        st = an().income_statement(D(2026, 1, 10), D(2026, 1, 10))
        self.assertEqual(st["total_expenses"], Decimal("1500.00"))

    def test_empty_period_has_no_savings_rate(self):
        st = an().income_statement(D(2025, 1, 1), D(2025, 1, 31))
        self.assertIsNone(st["savings_rate"])

    def test_refund_reduces_expense(self):
        led = parse_text('2026-01-01 * "Shop"\n  Expenses:A 100 USD\n  Assets:B\n'
                         '2026-01-02 * "Refund"\n  Expenses:A -30 USD\n  Assets:B\n')
        st = Analyzer(led, "USD", D(2026, 1, 31)).income_statement(D(2026, 1, 1), D(2026, 1, 31))
        self.assertEqual(st["total_expenses"], Decimal(70))

    def test_missing_rate_excluded_and_reported(self):
        led = parse_text('2026-01-01 * "Shop"\n  Expenses:A 100 GBP\n  Assets:B\n')
        a = Analyzer(led, "TRY", D(2026, 1, 31))
        self.assertEqual(a.income_statement(D(2026, 1, 1), D(2026, 1, 31))["total_expenses"], 0)
        self.assertEqual(a.missing, {"GBP"})

    def test_conversion_uses_rate_on_transaction_date(self):
        led = parse_text("2026-01-01 price USD 30 TRY\n2026-02-01 price USD 40 TRY\n"
                         '2026-01-10 * "A"\n  Expenses:X 1 USD\n  Assets:B\n'
                         '2026-02-10 * "B"\n  Expenses:X 1 USD\n  Assets:B\n')
        a = Analyzer(led, "TRY", D(2026, 3, 1))
        jan = a.income_statement(D(2026, 1, 1), D(2026, 1, 31))["total_expenses"]
        feb = a.income_statement(D(2026, 2, 1), D(2026, 2, 28))["total_expenses"]
        self.assertEqual((jan, feb), (Decimal(30), Decimal(40)))


class CashflowTests(unittest.TestCase):
    def test_months_listed_even_when_empty(self):
        rows = an().monthly_cashflow(D(2025, 11, 1), D(2026, 1, 31))
        self.assertEqual([r["month"] for r in rows], [D(2025, 11, 1), D(2025, 12, 1), D(2026, 1, 1)])
        self.assertEqual(rows[0]["income"], 0)
        self.assertIsNone(rows[0]["savings_rate"])
        self.assertEqual(rows[2]["net"], Decimal("3300.00"))


class BalanceSheetTests(unittest.TestCase):
    def test_balance_sheet_converts_usd(self):
        bs = an(today=D(2026, 2, 15)).balance_sheet()
        # bank 1500 TRY + 100 USD * 33 ; card -200
        self.assertEqual(bs["total_assets"], Decimal("1500") + Decimal("3300"))
        self.assertEqual(bs["total_liabilities"], Decimal("200"))
        self.assertEqual(bs["net_worth"], Decimal("4600"))

    def test_balance_sheet_as_of_earlier_date_uses_earlier_rate(self):
        bs = an(today=D(2026, 2, 15)).balance_sheet(D(2026, 1, 31))
        self.assertEqual(bs["total_assets"], Decimal("1500") + Decimal("3000"))

    def test_net_worth_series(self):
        s = an(today=D(2026, 2, 15)).net_worth_series(D(2026, 1, 1), D(2026, 2, 15))
        self.assertEqual([d for d, *_ in s], [D(2026, 1, 31), D(2026, 2, 15)])
        self.assertEqual(s[0][3], Decimal("1500") + Decimal("3000") - Decimal("200"))
        self.assertEqual(s[1][3], Decimal("4600"))

    def test_net_worth_series_before_any_data(self):
        s = an().net_worth_series(D(2025, 1, 1), D(2025, 2, 1))
        self.assertEqual([x[3] for x in s], [0, 0])

    def test_account_tree_aggregates_parents(self):
        bals = {"Assets:Bank:A": balances(small_ledger())["Assets:Bank"], }
        rows = list(account_tree(bals))
        self.assertEqual([r[2] for r in rows], ["Assets", "Assets:Bank", "Assets:Bank:A"])
        self.assertEqual(list(account_tree(bals, depth=2))[-1][2], "Assets:Bank")


BUDGET = ('budget Expenses:Food 1000 TRY monthly\nbudget Expenses:Fun 100 TRY monthly\n'
          '2026-03-05 * "A"\n  Expenses:Food 400 TRY\n  Assets:B\n'
          '2026-03-06 * "B"\n  Expenses:Fun 150 TRY\n  Assets:B\n'
          '2026-03-07 * "C"\n  Expenses:Other 50 TRY\n  Assets:B\n')


class BudgetTests(unittest.TestCase):
    def test_finished_month(self):
        b = Analyzer(parse_text(BUDGET), "TRY", D(2026, 4, 10)).budgets(D(2026, 3, 1))
        rows = {r["account"]: r for r in b["rows"]}
        self.assertEqual(rows["Expenses:Food"]["status"], "ok")
        self.assertEqual(rows["Expenses:Fun"]["status"], "over")
        self.assertEqual(rows["Expenses:Fun"]["remaining"], Decimal(-50))
        self.assertFalse(b["partial"])
        self.assertEqual(b["unbudgeted"], [("Expenses:Other", Decimal(50))])

    def test_sorted_by_usage(self):
        b = Analyzer(parse_text(BUDGET), "TRY", D(2026, 4, 10)).budgets(D(2026, 3, 1))
        self.assertEqual(b["rows"][0]["account"], "Expenses:Fun")

    def test_in_progress_month_projects(self):
        b = Analyzer(parse_text(BUDGET), "TRY", D(2026, 3, 10)).budgets()
        food = [r for r in b["rows"] if r["account"] == "Expenses:Food"][0]
        self.assertTrue(b["partial"])
        self.assertEqual(food["projected"], Decimal(400) / (Decimal(10) / Decimal(31)))
        self.assertEqual(food["status"], "on pace to exceed")

    def test_no_projection_in_first_days(self):
        b = Analyzer(parse_text(BUDGET), "TRY", D(2026, 3, 2)).budgets()
        self.assertTrue(all(r["projected"] is None for r in b["rows"]))

    def test_parent_budget_covers_children(self):
        led = parse_text('budget Expenses:Food 100 TRY\n2026-03-05 * "A"\n  Expenses:Food:Dining 60 TRY\n  Assets:B\n'
                         '2026-03-06 * "B"\n  Expenses:Food:Groceries 70 TRY\n  Assets:B\n')
        b = Analyzer(led, "TRY", D(2026, 4, 1)).budgets(D(2026, 3, 1))
        self.assertEqual(b["rows"][0]["actual"], Decimal(130))
        self.assertEqual(b["rows"][0]["status"], "over")

    def test_yearly_budget_scaled(self):
        led = parse_text('budget Expenses:A 1200 TRY yearly\n2026-03-05 * "A"\n  Expenses:A 101 TRY\n  Assets:B\n')
        b = Analyzer(led, "TRY", D(2026, 4, 1)).budgets(D(2026, 3, 1))
        self.assertEqual((b["rows"][0]["budget"], b["rows"][0]["status"]), (Decimal(100), "over"))


def monthly(payee, amounts, start=D(2026, 1, 5), account="Expenses:Subscriptions", day_step=None):
    out = []
    for i, amt in enumerate(amounts):
        y, m = divmod(start.year * 12 + start.month - 1 + i, 12)
        out.append('%04d-%02d-%02d * "%s"\n  %s %s TRY\n  Assets:B\n' % (y, m + 1, start.day, payee, account, amt))
    return "".join(out)


class RecurringTests(unittest.TestCase):
    def rec(self, text, today=D(2026, 8, 1)):
        return Analyzer(parse_text(text), "TRY", today).recurring()

    def test_monthly_fixed(self):
        r = self.rec(monthly("Spotify", ["59.99"] * 6), D(2026, 6, 20))
        self.assertEqual((len(r), r[0].period, r[0].kind, r[0].status), (1, "monthly", "fixed", "active"))
        self.assertEqual(r[0].typical, Decimal("59.99"))
        self.assertEqual(r[0].next_date, D(2026, 7, 5))
        self.assertAlmostEqual(float(r[0].annual_cost), 59.99 * 12, delta=1.5)

    def test_variable_bill(self):
        r = self.rec(monthly("Electric", ["510", "620", "480", "700", "555", "432"]))
        self.assertEqual(r[0].kind, "variable")

    def test_two_occurrences_not_enough(self):
        self.assertEqual(self.rec(monthly("Gym", ["10", "10"])), [])

    def test_yearly_needs_only_two(self):
        text = '2024-03-01 * "Insurance"\n  Expenses:I 900 TRY\n  Assets:B\n2025-03-01 * "Insurance"\n  Expenses:I 900 TRY\n  Assets:B\n'
        r = self.rec(text, D(2026, 1, 1))
        self.assertEqual((r[0].period, r[0].next_date), ("yearly", D(2026, 3, 1)))

    def test_irregular_not_recurring(self):
        days = [1, 3, 40, 47, 120, 125, 210]
        text = "".join('%s * "Shop"\n  Expenses:A 20 TRY\n  Assets:B\n' % (D(2026, 1, 1) + dt.timedelta(days=d))
                       for d in days)
        self.assertEqual(self.rec(text), [])

    def test_lapsed(self):
        r = self.rec(monthly("Old", ["10"] * 4), today=D(2026, 12, 1))
        self.assertEqual(r[0].status, "lapsed")

    def test_weekly(self):
        text = "".join('%s * "Market"\n  Expenses:A 50 TRY\n  Assets:B\n' % (D(2026, 1, 1) + dt.timedelta(days=7 * i))
                       for i in range(6))
        r = self.rec(text, D(2026, 2, 10))
        self.assertEqual(r[0].period, "weekly")

    def test_reference_numbers_in_names_do_not_split_groups(self):
        text = "".join('2026-%02d-05 * "NETFLIX.COM 8%03d"\n  Expenses:S 150 TRY\n  Assets:B\n' % (m, m * 7)
                       for m in range(1, 6))
        self.assertEqual(len(self.rec(text, D(2026, 6, 1))), 1)

    def test_recent_price_change_detected(self):
        r = self.rec(monthly("Netflix", ["150"] * 5 + ["190"]), D(2026, 6, 20))
        self.assertEqual(r[0].price_change[:2], (Decimal(150), Decimal(190)))
        self.assertEqual(r[0].price_change[2], D(2026, 6, 5))

    def test_old_price_change_not_reported(self):
        r = self.rec(monthly("Netflix", ["150"] * 3 + ["190"] * 10), D(2027, 4, 20))
        self.assertIsNone(r[0].price_change)

    def test_income_is_never_recurring_expense(self):
        text = "".join('2026-%02d-01 * "Employer"\n  Income:Salary -100 TRY\n  Assets:B\n' % m for m in range(1, 6))
        self.assertEqual(self.rec(text), [])


class AnomalyTests(unittest.TestCase):
    def base(self, extra, n=8):
        text = "".join('2026-%02d-%02d * "Shop %d"\n  Expenses:Food 100 TRY\n  Assets:B\n' % (1 + i // 28, 1 + i % 28, i % 3)
                       for i in range(n))
        return parse_text(text + extra)

    def test_outlier_flagged(self):
        led = self.base('2026-02-20 * "Shop 1"\n  Expenses:Food 2000 TRY\n  Assets:B\n')
        f = Analyzer(led, "TRY", D(2026, 3, 1)).anomalies()
        self.assertEqual([x.kind for x in f], ["outlier"])
        self.assertEqual(f[0].amount, Decimal(2000))

    def test_new_merchant_large(self):
        led = self.base('2026-02-20 * "Fancy Place"\n  Expenses:Food 2000 TRY\n  Assets:B\n')
        f = Analyzer(led, "TRY", D(2026, 3, 1)).anomalies()
        self.assertEqual(f[0].kind, "new-large")

    def test_normal_spend_not_flagged(self):
        led = self.base('2026-02-20 * "Shop 1"\n  Expenses:Food 110 TRY\n  Assets:B\n')
        self.assertEqual(Analyzer(led, "TRY", D(2026, 3, 1)).anomalies(), [])

    def test_too_little_history(self):
        led = self.base('2026-02-20 * "Shop 1"\n  Expenses:Food 2000 TRY\n  Assets:B\n', n=3)
        kinds = {f.kind for f in Analyzer(led, "TRY", D(2026, 3, 1)).anomalies()}
        self.assertFalse(kinds & {"outlier", "new-large"})

    def test_old_outliers_outside_lookback_ignored(self):
        led = self.base('2026-02-20 * "Shop 1"\n  Expenses:Food 2000 TRY\n  Assets:B\n')
        self.assertEqual(Analyzer(led, "TRY", D(2027, 3, 1)).anomalies(), [])

    def test_duplicate_charge(self):
        text = ('2026-02-10 * "Gadget Store"\n  Expenses:Shop 499 TRY\n  Assets:B\n'
                '2026-02-11 * "Gadget Store"\n  Expenses:Shop 499 TRY\n  Assets:B\n')
        f = Analyzer(parse_text(text), "TRY", D(2026, 3, 1)).anomalies()
        self.assertEqual([x.kind for x in f], ["duplicate"])

    def test_daily_habit_is_not_duplicate(self):
        text = "".join('2026-02-%02d * "Coffee"\n  Expenses:Food 5 TRY\n  Assets:B\n' % d for d in range(1, 12))
        self.assertEqual(Analyzer(parse_text(text), "TRY", D(2026, 3, 1)).anomalies(), [])

    def test_fixed_recurring_charges_are_not_outliers(self):
        text = monthly("Gym", ["900"] * 8) + monthly("Spotify", ["60"] * 8, account="Expenses:Subscriptions")
        self.assertEqual(Analyzer(parse_text(text), "TRY", D(2026, 9, 1)).anomalies(), [])

    def test_price_change_reported(self):
        text = monthly("Netflix", ["150"] * 5 + ["190"])
        f = Analyzer(parse_text(text), "TRY", D(2026, 6, 20)).anomalies()
        self.assertEqual([x.kind for x in f], ["price-change"])


class HealthTests(unittest.TestCase):
    def ledger(self):
        rows = ['2026-01-01 open Assets:Bank:Checking TRY\n']
        for m in (1, 2, 3):
            rows.append('2026-%02d-01 * "Job"\n  Assets:Bank:Checking 1000 TRY\n  Income:Salary\n' % m)
            rows.append('2026-%02d-02 * "Rent"\n  Expenses:Rent 600 TRY\n  Assets:Bank:Checking\n' % m)
        return parse_text("".join(rows))

    def test_ratios(self):
        h = Analyzer(self.ledger(), "TRY", D(2026, 4, 15)).health()
        self.assertEqual((h["avg_income"], h["avg_expenses"]), (Decimal(1000), Decimal(600)))
        self.assertEqual(h["savings_rate"], Decimal("0.4"))
        self.assertEqual(h["liquid_assets"], Decimal(1200))
        self.assertEqual(h["months_of_cover"], Decimal(2))
        self.assertEqual(h["months_used"], 3)

    def test_no_complete_month(self):
        h = Analyzer(self.ledger(), "TRY", D(2026, 1, 15)).health()
        self.assertEqual(h["months_used"], 0)
        self.assertIsNone(h["savings_rate"])
        self.assertTrue(any("no complete month" in n for n in h["notes"]))

    def test_liquid_fallback_to_all_assets(self):
        led = parse_text('2026-01-01 * "x"\n  Assets:Broker 500 USD\n  Equity:Opening\n')
        h = Analyzer(led, "USD", D(2026, 2, 1)).health()
        self.assertEqual(h["liquid_assets"], Decimal(500))
        self.assertTrue(any("used all Assets" in n for n in h["notes"]))

    def test_forecast_is_linear(self):
        fc = Analyzer(self.ledger(), "TRY", D(2026, 4, 15)).forecast(3)
        self.assertEqual(fc["monthly_net"], Decimal(400))
        self.assertEqual([v for _, v in fc["rows"]], [Decimal(1600), Decimal(2000), Decimal(2400)])
        self.assertEqual(fc["rows"][0][0], D(2026, 5, 1))


class TopPayeeTests(unittest.TestCase):
    def test_top(self):
        rows = an().top_payees(D(2026, 1, 1), D(2026, 1, 31), 5)
        self.assertEqual([(n, t, c) for n, t, c in rows], [("Landlord", Decimal("1500.00"), 1),
                                                           ("Migros", Decimal("200.00"), 1)])


class DemoDataTests(unittest.TestCase):
    """The synthetic demo ledger must stay valid and produce sensible results."""

    @classmethod
    def setUpClass(cls):
        cls.ledger = parse_text(make_ledger())
        cls.today = D(2026, 10, 31)

    def test_demo_is_valid(self):
        from pocketledger.validate import validate
        self.assertEqual([i for i in validate(self.ledger, self.today) if i.severity == "error"], [])

    def test_demo_findings(self):
        a = Analyzer(self.ledger, None, self.today)
        kinds = {f.kind for f in a.anomalies()}
        self.assertTrue({"duplicate", "price-change", "outlier"} <= kinds)
        labels = {r.label for r in a.recurring()}
        self.assertTrue({"Netflix", "Spotify", "Fitness Club", "Landlord"} <= labels)

    def test_demo_is_deterministic(self):
        self.assertEqual(make_ledger(), make_ledger())
        self.assertNotEqual(make_ledger(), make_ledger(seed=8))


if __name__ == "__main__":
    unittest.main()
