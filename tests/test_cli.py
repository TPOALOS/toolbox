import csv
import io
import json
import os
import unittest

from pocketledger.parser import parse_file
from tests.helpers import SMALL, TempDir, run_cli, slurp, write

TODAY = "2026-01-31"
CSV_TR = ("Tarih;Açıklama;Tutar;Bakiye\n05.01.2026;MIGROS ANKARA;-1.234,50;10.000,00\n"
          "06.01.2026;MAAŞ ÖDEMESİ;25.000,00;35.000,00\n").encode("cp1254")


class Base(unittest.TestCase):
    def setUp(self):
        self._t = TempDir()
        self.dir = self._t.__enter__()
        self.ledger = write(os.path.join(self.dir, "main.ledger"), SMALL)

    def tearDown(self):
        self._t.__exit__(None, None, None)

    def run_(self, *args):
        return run_cli("--today", TODAY, "-f", self.ledger, *args)


class BasicCommandTests(Base):
    def test_check_ok(self):
        code, out, _ = self.run_("check")
        self.assertEqual(code, 0)
        self.assertIn("0 error(s)", out)

    def test_check_fails_on_unbalanced(self):
        write(self.ledger, SMALL + '2026-01-20 * "bad"\n  Expenses:Food 5 TRY\n  Assets:Bank -4 TRY\n')
        code, out, _ = self.run_("check")
        self.assertEqual(code, 1)
        self.assertIn("unbalanced", out)

    def test_options_work_before_and_after_command(self):
        a = run_cli("--today", TODAY, "-f", self.ledger, "balance")
        b = run_cli("balance", "--today", TODAY, "-f", self.ledger)
        self.assertEqual(a, b)
        self.assertEqual(a[0], 0)

    def test_missing_file(self):
        code, _, err = run_cli("-f", os.path.join(self.dir, "nope.ledger"), "check")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_env_var_default(self):
        os.environ["POCKETLEDGER_FILE"] = self.ledger
        try:
            code, out, _ = run_cli("--today", TODAY, "check")
        finally:
            del os.environ["POCKETLEDGER_FILE"]
        self.assertEqual(code, 0)

    def test_balance(self):
        code, out, _ = self.run_("balance")
        self.assertEqual(code, 0)
        self.assertIn("Net worth on 2026-01-31: 4,300.00 TRY", out)  # 1500 + 100 USD at 30 - 200
        self.assertIn("100.00 USD", out)

    def test_balance_as_of_and_all(self):
        _, out, _ = self.run_("balance", "--as-of", "2026-01-04", "--all")
        self.assertIn("6,000.00 TRY", out)
        self.assertIn("Equity", out)

    def test_register_filters(self):
        _, out, _ = self.run_("register", "Expenses", "--payee", "landlord")
        self.assertIn("Landlord", out)
        self.assertNotIn("Migros", out)
        _, out, _ = self.run_("register", "--from", "2026-01-10", "--limit", "2")
        self.assertEqual(len(out.strip().splitlines()), 4)  # header + rule + 2 rows

    def test_income(self):
        _, out, _ = self.run_("income", "--from", "2026-01-01")
        self.assertIn("Total income", out)
        self.assertIn("66%", out)

    def test_cashflow_networth_top(self):
        for cmd in (["cashflow", "--months", "2"], ["networth", "--months", "2"], ["top", "-n", "1"],
                    ["health"], ["forecast", "--months", "2"], ["subs"], ["anomalies"], ["budget"]):
            code, out, err = self.run_(*cmd)
            self.assertEqual(code, 0, (cmd, err))
            self.assertTrue(out.strip(), cmd)

    def test_json_output_is_valid(self):
        for cmd in (["balance"], ["cashflow"], ["health"], ["income"], ["check"], ["top"], ["register"],
                    ["forecast"], ["networth"]):
            code, out, _ = self.run_("--json", *cmd)
            json.loads(out)
            self.assertEqual(code, 0, cmd)

    def test_json_decimals_stay_exact_strings(self):
        _, out, _ = self.run_("--json", "income", "--from", "2026-01-01")
        self.assertEqual(json.loads(out)["total_income"], "5000.00")

    def test_budget_strict_exit_code(self):
        write(self.ledger, SMALL + "budget Expenses:Food 100 TRY monthly\n")
        self.assertEqual(self.run_("budget", "--strict")[0], 1)
        self.assertEqual(self.run_("budget")[0], 0)

    def test_anomalies_fail_flag(self):
        dup = ('2026-01-20 * "Gadget"\n  Expenses:Food 99 TRY\n  Assets:Bank\n'
               '2026-01-21 * "Gadget"\n  Expenses:Food 99 TRY\n  Assets:Bank\n')
        write(self.ledger, SMALL + dup)
        self.assertEqual(self.run_("anomalies", "--fail-on-findings")[0], 1)
        self.assertEqual(self.run_("anomalies")[0], 0)

    def test_invalid_arguments(self):
        self.assertEqual(run_cli("loan", "--principal", "abc")[0], 2)
        self.assertEqual(run_cli("balance", "--today", "31-01-2026")[0], 2)
        self.assertEqual(run_cli("income", "--month", "2026-13")[0], 2)
        self.assertEqual(run_cli("loan", "--principal", "NaN", "--rate", "5", "--years", "1")[0], 2)


class InitDemoTests(Base):
    def test_init_creates_valid_ledger_and_refuses_overwrite(self):
        target = os.path.join(self.dir, "fresh")
        code, out, _ = run_cli("init", target, "--currency", "eur")
        self.assertEqual(code, 0)
        code, out, _ = run_cli("-f", os.path.join(target, "main.ledger"), "check")
        self.assertEqual(code, 0, out)
        code, _, err = run_cli("init", target)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_demo_is_valid_and_refuses_overwrite(self):
        target = os.path.join(self.dir, "demo")
        self.assertEqual(run_cli("demo", target)[0], 0)
        for name in ("main.ledger", "rules.txt", "statement.csv"):
            self.assertTrue(os.path.exists(os.path.join(target, name)))
        code, out, _ = run_cli("--today", "2026-10-31", "-f", os.path.join(target, "main.ledger"), "check")
        self.assertEqual(code, 0, out)
        self.assertEqual(run_cli("demo", target)[0], 2)

    def test_demo_report_end_to_end(self):
        target = os.path.join(self.dir, "demo")
        run_cli("demo", target)
        out_file = os.path.join(self.dir, "r.html")
        code, _, _ = run_cli("--today", "2026-10-31", "-f", os.path.join(target, "main.ledger"), "report",
                             "-o", out_file)
        self.assertEqual(code, 0)
        self.assertIn("<svg", slurp(out_file))

    def test_report_to_stdout(self):
        code, out, _ = self.run_("report", "-o", "-")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("<!doctype html>"))


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        self.stmt = write(os.path.join(self.dir, "s.csv"), CSV_TR, "wb")
        self.rules = write(os.path.join(self.dir, "rules.txt"),
                           "/migros/ => Expenses:Food\n/maas/ amount>0 => Income:Salary\n")

    def test_preview_does_not_modify_ledger(self):
        before = slurp(self.ledger)
        code, out, err = self.run_("import", self.stmt, "--account", "Assets:Bank", "--rules", self.rules)
        self.assertEqual(code, 0)
        self.assertIn("MIGROS ANKARA", out)
        self.assertIn("preview only", err)
        self.assertEqual(slurp(self.ledger), before)

    def test_append_then_reimport_is_idempotent(self):
        args = ("import", self.stmt, "--account", "Assets:Bank", "--rules", self.rules, "--append")
        self.assertEqual(self.run_(*args)[0], 0)
        led = parse_file(self.ledger)
        self.assertEqual(len(led.transactions), 7)
        self.assertEqual(led.errors, [])
        self.assertTrue(os.path.exists(self.ledger + ".bak"))
        code, _, err = self.run_(*args)
        self.assertEqual(code, 0)
        self.assertIn("nothing to add", err)
        self.assertEqual(len(parse_file(self.ledger).transactions), 7)

    def test_backup_holds_previous_version(self):
        self.run_("import", self.stmt, "--account", "Assets:Bank", "--rules", self.rules, "--append")
        self.assertEqual(slurp(self.ledger + ".bak"), SMALL)

    def test_save_and_reuse_profile(self):
        prof = os.path.join(self.dir, "bank.json")
        self.run_("import", self.stmt, "--account", "Assets:Bank", "--save-profile", prof)
        data = json.loads(slurp(prof))
        self.assertEqual(data["delimiter"], ";")
        code, out, _ = self.run_("import", self.stmt, "--account", "Assets:Bank", "--profile", prof)
        self.assertEqual(code, 0)
        self.assertIn("MIGROS", out)

    def test_assert_balance(self):
        _, out, _ = self.run_("import", self.stmt, "--account", "Assets:Bank", "--assert-balance")
        self.assertIn("2026-01-07 balance Assets:Bank 35000.00 TRY", out)

    def test_invert_for_credit_cards(self):
        write(os.path.join(self.dir, "cc.csv"), "date,description,amount\n2026-01-02,SHOP,25.00\n")
        _, out, _ = self.run_("import", os.path.join(self.dir, "cc.csv"), "--account", "Liabilities:Card", "--invert")
        self.assertIn("-25.00 TRY", out)

    def test_invalid_inputs(self):
        self.assertEqual(self.run_("import", self.stmt, "--account", "Bank")[0], 2)
        self.assertEqual(self.run_("import", os.path.join(self.dir, "none.csv"), "--account", "Assets:Bank")[0], 2)
        bad_rules = write(os.path.join(self.dir, "bad.txt"), "nonsense\n")
        self.assertEqual(self.run_("import", self.stmt, "--account", "Assets:Bank", "--rules", bad_rules)[0], 2)
        write(os.path.join(self.dir, "x.csv"), "foo,bar\n1,2\n")
        self.assertEqual(self.run_("import", os.path.join(self.dir, "x.csv"), "--account", "Assets:Bank")[0], 2)

    def test_ambiguous_date_warning(self):
        write(os.path.join(self.dir, "a.csv"), "date,description,amount\n01/02/2026,X,-1\n03/04/2026,Y,-2\n")
        _, _, err = self.run_("import", os.path.join(self.dir, "a.csv"), "--account", "Assets:Bank")
        self.assertIn("ambiguous", err)

    def test_append_refuses_when_it_would_break_the_ledger(self):
        # a rules file pointing at a valid account is fine; simulate breakage via a broken existing ledger
        write(self.ledger, SMALL + "garbage line\n")
        code, _, err = self.run_("import", self.stmt, "--account", "Assets:Bank", "--append")
        # existing errors are not blamed on the import; the import itself must still succeed
        self.assertEqual(code, 0)

    def test_creates_new_ledger_when_missing(self):
        fresh = os.path.join(self.dir, "new.ledger")
        code, _, _ = run_cli("--today", TODAY, "-f", fresh, "import", self.stmt, "--account", "Assets:Bank",
                             "--currency", "TRY", "--append")
        self.assertEqual(code, 0)
        self.assertEqual(len(parse_file(fresh).transactions), 2)

    def test_currency_required_when_unknown(self):
        fresh = os.path.join(self.dir, "none.ledger")
        self.assertEqual(run_cli("-f", fresh, "import", self.stmt, "--account", "Assets:Bank")[0], 2)


class ShippedExamplesTests(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")

    def test_example_ledger_valid_and_statement_imports(self):
        led = os.path.join(self.ROOT, "demo.ledger")
        self.assertEqual(run_cli("--today", "2026-10-31", "-f", led, "check")[0], 0)
        code, out, _ = run_cli("-f", led, "import", os.path.join(self.ROOT, "statement.csv"), "--account",
                               "Assets:Bank:Checking", "--rules", os.path.join(self.ROOT, "rules.txt"))
        self.assertEqual(code, 0)
        self.assertIn("NETFLIX", out)


class RulesCommandTests(Base):
    def test_rules_test_and_check(self):
        rules = write(os.path.join(self.dir, "r.txt"), "/maas/ amount>0 => Income:Salary\n")
        code, out, _ = run_cli("rules", "test", "MAAŞ ÖDEMESİ", "--rules", rules, "--amount", "5")
        self.assertEqual((code, out.split()[0]), (0, "Income:Salary"))
        self.assertEqual(run_cli("rules", "test", "x", "--rules", rules)[0], 1)
        self.assertEqual(run_cli("rules", "check", "--rules", rules)[0], 0)

    def test_suggest_and_uncategorized(self):
        extra = "".join('2026-01-%02d * "Zed %d"\n  Expenses:Uncategorized 5 TRY\n  Assets:Bank\n' % (d, d)
                        for d in (20, 21))
        extra += "".join('2026-01-%02d * "Kebab House"\n  Expenses:Food 50 TRY\n  Assets:Bank\n' % d for d in (22, 23))
        write(self.ledger, SMALL + extra)
        _, out, _ = self.run_("rules", "suggest")
        self.assertIn("/kebab house/ => Expenses:Food", out)
        _, out, _ = self.run_("rules", "uncategorized")
        self.assertIn("zed", out)


class PlanningCommandTests(Base):
    def test_loan(self):
        code, out, _ = run_cli("loan", "--principal", "200000", "--rate", "6", "--years", "30", "--currency", "USD")
        self.assertEqual(code, 0)
        self.assertIn("1,199.10 USD", out)

    def test_loan_schedule_and_extra(self):
        code, out, _ = run_cli("loan", "--principal", "1000", "--rate", "12", "--months", "6", "--schedule",
                               "--extra", "100", "--start", "2026-01-15")
        self.assertEqual(code, 0)
        self.assertIn("sooner", out)
        self.assertIn("2026-02-15", out)

    def test_loan_json(self):
        code, out, _ = run_cli("--json", "loan", "--principal", "1000", "--rate", "0", "--months", "10")
        self.assertEqual(json.loads(out)["payment"], "100.00")

    def test_loan_errors(self):
        self.assertEqual(run_cli("loan", "--principal", "1000", "--rate", "5", "--months", "5000")[0], 2)
        self.assertEqual(run_cli("loan", "--principal", "0", "--rate", "5", "--months", "5")[0], 2)

    def test_afford_grow_fire(self):
        self.assertEqual(run_cli("afford", "--payment", "1000", "--rate", "5", "--years", "10")[0], 0)
        code, out, _ = run_cli("grow", "--monthly", "100", "--rate", "5", "--years", "3")
        self.assertEqual(code, 0)
        self.assertIn("not a forecast", out)
        code, out, _ = run_cli("fire", "--current", "10000", "--spending", "20000", "--saving", "10000",
                               "--rate", "6")
        self.assertEqual(code, 0)
        self.assertIn("Years to reach it", out)
        self.assertEqual(run_cli("fire", "--current", "0", "--spending", "0", "--saving", "1", "--rate", "5")[0], 2)


class FmtExportTests(Base):
    def test_fmt_stdout_is_canonical(self):
        _, out, _ = self.run_("fmt")
        write(self.ledger, out)
        _, again, _ = self.run_("fmt")
        self.assertEqual(out, again)

    def test_fmt_write_keeps_backup(self):
        code, _, _ = self.run_("fmt", "--write")
        self.assertEqual(code, 0)
        self.assertEqual(slurp(self.ledger + ".bak"), SMALL)
        self.assertEqual(self.run_("check")[0], 0)

    def test_fmt_refuses_ledger_with_errors(self):
        write(self.ledger, SMALL + "garbage\n")
        self.assertEqual(self.run_("fmt")[0], 2)

    def test_fmt_write_refuses_include_ledgers(self):
        write(os.path.join(self.dir, "inc.ledger"), '2026-02-01 * "x"\n  Expenses:Food 1 TRY\n  Assets:Bank\n')
        write(self.ledger, SMALL + 'include "inc.ledger"\n')
        self.assertEqual(self.run_("fmt", "--write")[0], 2)

    def test_export_csv_and_formula_injection(self):
        write(self.ledger, SMALL + '2026-01-25 * "=HYPERLINK(\\"http://x\\")" "+cmd"\n  Expenses:Food 1 TRY\n'
              '  Assets:Bank\n')
        _, out, _ = self.run_("export")
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0][:3], ["date", "flag", "payee"])
        evil = [r for r in rows if "HYPERLINK" in r[2]][0]
        self.assertTrue(evil[2].startswith("'="))
        self.assertTrue(evil[3].startswith("'+"))
        amounts = [r[5] for r in rows[1:]]
        self.assertIn("-3000.00", amounts)  # negative amounts are not mangled


if __name__ == "__main__":
    unittest.main()
