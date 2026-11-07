import datetime as dt
import unittest
from decimal import Decimal

from pocketledger.importers import (Profile, StatementError, build_transactions, decode_bytes, detect_date_format,
                                    guess_profile, read_rows, read_statement, sniff_delimiter)
from pocketledger.parser import format_transaction, parse_text
from pocketledger.rules import (categorize, fold_pattern, merchant_key, parse_rules, rule_line, suggest_rules,
                                uncategorized_summary)

D = dt.date


class RuleParsingTests(unittest.TestCase):
    def test_basic(self):
        rules, errs = parse_rules("/migros|bim/ => Expenses:Groceries\n")
        self.assertEqual(errs, [])
        self.assertEqual(rules[0].account, "Expenses:Groceries")

    def test_comments_and_blank(self):
        rules, errs = parse_rules("# hi\n\n/a/ => Expenses:A\n")
        self.assertEqual((len(rules), errs), (1, []))

    def test_conditions(self):
        rules, _ = parse_rules("/pay/ amount>0 amount<=1000 => Income:Pay\n")
        self.assertEqual(rules[0].conds, [(">", Decimal(0)), ("<=", Decimal(1000))])

    def test_payee_and_tags(self):
        rules, _ = parse_rules('/nf/ => Expenses:S payee="Netflix Inc" #fun #sub\n')
        self.assertEqual(rules[0].payee, "Netflix Inc")
        self.assertEqual(rules[0].tags, ("fun", "sub"))

    def test_errors_are_reported_with_line_numbers(self):
        rules, errs = parse_rules("garbage\n/(/ => Expenses:A\n/a/ => notanaccount\n/b/ amount~1 => Expenses:B\n")
        self.assertEqual(rules, [])
        self.assertEqual([e.split(":")[0] for e in errs], ["line 1", "line 2", "line 3", "line 4"])

    def test_overlong_pattern_rejected(self):
        rules, errs = parse_rules("/%s/ => Expenses:A\n" % ("a" * 400))
        self.assertEqual(rules, [])
        self.assertTrue(errs)

    def test_escaped_slash_in_pattern(self):
        rules, errs = parse_rules(r"/a\/b/ => Expenses:A" + "\n")
        self.assertEqual(errs, [])
        self.assertTrue(rules[0].matches("xx a/b yy"))


class CategorizeTests(unittest.TestCase):
    def setUp(self):
        self.rules, _ = parse_rules("/maaş|salary/ amount>0 => Income:Salary\n/migros/ => Expenses:Groceries\n"
                                    "/atm/ amount<=-500 => Expenses:Cash\n/atm/ => Expenses:Fees\n")

    def test_turkish_folding(self):
        r = categorize(self.rules, "MAAS ODEMESI", Decimal(100))
        self.assertEqual(r.account, "Income:Salary")

    def test_case_insensitive(self):
        self.assertEqual(categorize(self.rules, "MiGrOs Ankara").account, "Expenses:Groceries")

    def test_amount_condition(self):
        self.assertIsNone(categorize(self.rules[:1], "salary refund", Decimal(-5)))

    def test_condition_requires_amount(self):
        self.assertIsNone(categorize(self.rules[:1], "salary"))

    def test_first_match_wins(self):
        self.assertEqual(categorize(self.rules, "ATM withdrawal", Decimal(-1000)).account, "Expenses:Cash")
        self.assertEqual(categorize(self.rules, "ATM withdrawal", Decimal(-100)).account, "Expenses:Fees")

    def test_no_match(self):
        self.assertIsNone(categorize(self.rules, "unknown shop", Decimal(-1)))

    def test_fold_pattern_keeps_metacharacters(self):
        self.assertEqual(fold_pattern(r"\d+ç"), r"\d+c")

    def test_regex_metachar_pattern_still_works_after_folding(self):
        rules, _ = parse_rules(r"/ref\d{3}/ => Expenses:A" + "\n")
        self.assertTrue(rules[0].matches("REF123"))
        self.assertFalse(rules[0].matches("REFabc"))


class SuggestionTests(unittest.TestCase):
    TXT = "".join('2026-01-%02d * "%s"\n  Expenses:%s 10 USD\n  Assets:Bank\n' % (d, p, c)
                  for d, p, c in [(1, "Migros 123", "Food"), (2, "Migros 456", "Food"), (3, "Migros 789", "Food"),
                                  (4, "Shell", "Fuel"), (5, "Shell", "Fuel"), (6, "Odd", "A"), (7, "Odd", "B"),
                                  (8, "Single", "X")])

    def test_suggestions(self):
        sug = suggest_rules(parse_text(self.TXT))
        keys = {k: (a, n) for k, a, n, _ in sug}
        self.assertEqual(keys["migros"], ("Expenses:Food", 3))
        self.assertEqual(keys["shell"], ("Expenses:Fuel", 2))
        self.assertNotIn("odd", keys)      # categories disagree 50/50
        self.assertNotIn("single", keys)   # only one example

    def test_suggestions_sorted_by_count(self):
        sug = suggest_rules(parse_text(self.TXT))
        self.assertEqual(sug[0][0], "migros")

    def test_uncategorized_excluded_from_suggestions(self):
        txt = "".join('2026-01-0%d * "Zed"\n  Expenses:Uncategorized 1 USD\n  Assets:Bank\n' % d for d in (1, 2, 3))
        self.assertEqual(suggest_rules(parse_text(txt)), [])

    def test_rule_line_roundtrip(self):
        line = rule_line("cafe nero", "Expenses:Dining")
        rules, errs = parse_rules(line + "\n")
        self.assertEqual(errs, [])
        self.assertTrue(rules[0].matches("CAFE NERO 22"))

    def test_merchant_key(self):
        self.assertEqual(merchant_key("MIGROS ANKARA 4421 TR12"), "migros ankara")
        self.assertEqual(merchant_key("Spotify P1A2B3"), "spotify")
        self.assertEqual(merchant_key(""), "")

    def test_uncategorized_summary(self):
        txt = "".join('2026-01-0%d * "Zed %d"\n  Expenses:Uncategorized 5 USD\n  Assets:Bank\n' % (d, d) for d in (1, 2))
        rows = uncategorized_summary(parse_text(txt))
        self.assertEqual(rows, [("zed", 2, Decimal(10), "USD")])


CSV_TR = ("İşlem Tarihi;Açıklama;Tutar;Bakiye\n"
          "05.01.2026;MIGROS ANKARA;-1.234,50;10.000,00\n"
          "06.01.2026;MAAŞ ÖDEMESİ;25.000,00;35.000,00\n"
          "06.01.2026;MIGROS ANKARA;-1.234,50;33.765,50\n")
CSV_US = ("Date,Description,Debit,Credit,Balance\n"
          "01/15/2026,COFFEE,4.50,,995.50\n"
          "01/20/2026,PAYROLL,,2500.00,3495.50\n"
          "01/31/2026,TOTAL,,,\n")
CSV_ISO = "date,payee,amount\n2026-03-01,Shop,-12.30\n2026-03-02,Refund,4.00\n"


class SniffTests(unittest.TestCase):
    def test_delimiters(self):
        self.assertEqual(sniff_delimiter("a;b;c\n1;2;3\n"), ";")
        self.assertEqual(sniff_delimiter("a,b,c\n1,2,3\n"), ",")
        self.assertEqual(sniff_delimiter("a\tb\tc\n1\t2\t3\n"), "\t")
        self.assertEqual(sniff_delimiter("a|b|c\n1|2|3\n"), "|")

    def test_quoted_commas_in_semicolon_file(self):
        self.assertEqual(sniff_delimiter('a;b;c\n"1,5";2;3\n"2,5";3;4\n'), ";")

    def test_encoding_fallbacks(self):
        self.assertEqual(decode_bytes("İşlem".encode("utf-8-sig"))[1], "utf-8-sig")
        self.assertEqual(decode_bytes("Açıklama".encode("cp1254"))[0], "Açıklama")
        with self.assertRaises(StatementError):
            decode_bytes(b"abc", "no-such-codec")

    def test_date_format_detection(self):
        self.assertEqual(detect_date_format(["2026-01-31"]), ("%Y-%m-%d", False))
        self.assertEqual(detect_date_format(["31.01.2026", "01.02.2026"])[0], "%d.%m.%Y")
        self.assertEqual(detect_date_format(["13/01/2026", "01/02/2026"])[0], "%d/%m/%Y")
        self.assertEqual(detect_date_format(["01/13/2026", "02/01/2026"])[0], "%m/%d/%Y")
        self.assertEqual(detect_date_format(["01/02/2026"]), ("%d/%m/%Y", True))
        self.assertEqual(detect_date_format(["2026-01-05 14:33:10"])[0], "%Y-%m-%d")
        self.assertEqual(detect_date_format(["nonsense"]), (None, False))


class ReadStatementTests(unittest.TestCase):
    def test_turkish_bank_file(self):
        prof, rows, skipped = read_statement(CSV_TR.encode("cp1254"))
        self.assertEqual((prof.delimiter, prof.date_format, prof.decimal), (";", "%d.%m.%Y", ","))
        self.assertEqual(skipped, [])
        self.assertEqual([r.amount for r in rows], [Decimal("-1234.50"), Decimal("25000.00"), Decimal("-1234.50")])
        self.assertEqual(rows[0].date, D(2026, 1, 5))
        self.assertEqual(rows[1].description, "MAAŞ ÖDEMESİ")
        self.assertEqual(rows[2].balance, Decimal("33765.50"))

    def test_debit_credit_columns_and_footer_skipped(self):
        prof, rows, skipped = read_statement(CSV_US.encode())
        self.assertEqual(prof.date_format, "%m/%d/%Y")
        self.assertEqual([r.amount for r in rows], [Decimal("-4.50"), Decimal("2500.00")])
        self.assertEqual(len(skipped), 1)

    def test_iso_headers_detected(self):
        prof, rows, _ = read_statement(CSV_ISO.encode())
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].description, "Shop")

    def test_headerless_file(self):
        prof, rows, _ = read_statement(b"2026-01-01,Coffee,-3.50\n2026-01-02,Tea,-2.00\n")
        self.assertIsNone(prof.header_row)
        self.assertEqual([r.amount for r in rows], [Decimal("-3.50"), Decimal("-2.00")])

    def test_invert(self):
        prof = guess_profile(read_rows(CSV_ISO, ","), ",")
        prof.invert = True
        _, rows, _ = read_statement(CSV_ISO.encode(), prof)
        self.assertEqual(rows[0].amount, Decimal("12.30"))

    def test_unreadable_amount_skipped_with_reason(self):
        data = "date,description,amount\n2026-01-01,A,abc\n2026-01-02,B,5\n"
        _, rows, skipped = read_statement(data.encode())
        self.assertEqual(len(rows), 1)
        self.assertEqual(skipped, [(2, "unreadable amount")])

    def test_no_date_column_is_an_error(self):
        with self.assertRaises(StatementError):
            read_statement(b"a,b,c\nx,y,z\n")

    def test_empty_file(self):
        with self.assertRaises(StatementError):
            read_statement(b"")

    def test_profile_roundtrip(self):
        prof, _, _ = read_statement(CSV_TR.encode("cp1254"))
        again = Profile.from_json(prof.to_json())
        self.assertEqual(again, prof)
        _, rows, _ = read_statement(CSV_TR.encode("cp1254"), again)
        self.assertEqual(len(rows), 3)

    def test_profile_ignores_unknown_keys(self):
        prof = Profile.from_json('{"delimiter": ";", "nonsense": 1, "description": 2}')
        self.assertEqual(prof.description, [2])

    def test_import_ids_stable_and_unique(self):
        _, a, _ = read_statement(CSV_TR.encode("cp1254"))
        _, b, _ = read_statement(CSV_TR.encode("cp1254"))
        self.assertEqual([r.import_id for r in a], [r.import_id for r in b])
        self.assertEqual(len({r.import_id for r in a}), 3)  # two identical MIGROS rows differ by occurrence

    def test_identical_rows_same_file_both_kept(self):
        data = "date,description,amount\n2026-01-01,Coffee,-3\n2026-01-01,Coffee,-3\n"
        _, rows, _ = read_statement(data.encode())
        res = build_transactions(rows, "Assets:Bank", "USD")
        self.assertEqual(len(res.transactions), 2)

    def test_row_limit(self):
        from pocketledger import importers
        old = importers.MAX_ROWS
        importers.MAX_ROWS = 3
        try:
            with self.assertRaises(StatementError):
                read_statement(("date,description,amount\n" + "2026-01-01,a,1\n" * 10).encode())
        finally:
            importers.MAX_ROWS = old


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.prof, self.rows, _ = read_statement(CSV_TR.encode("cp1254"))
        self.rules, _ = parse_rules("/migros/ => Expenses:Groceries\n/maas/ amount>0 => Income:Salary\n")

    def test_categorised_and_flagged(self):
        res = build_transactions(self.rows, "Assets:Bank", "TRY", rules=self.rules)
        self.assertEqual([t.flag for t in res.transactions], ["*", "*", "*"])
        self.assertEqual(res.uncategorized, 0)
        self.assertEqual(res.transactions[0].resolved()[1].account, "Expenses:Groceries")

    def test_uncategorised_gets_bang_and_default_account(self):
        res = build_transactions(self.rows, "Assets:Bank", "TRY")
        self.assertEqual(res.uncategorized, 3)
        self.assertTrue(all(t.flag == "!" for t in res.transactions))
        self.assertEqual(res.transactions[0].postings[1].account, "Expenses:Uncategorized")
        self.assertEqual(res.transactions[1].postings[1].account, "Income:Uncategorized")

    def test_reimport_creates_no_duplicates(self):
        res = build_transactions(self.rows, "Assets:Bank", "TRY", rules=self.rules)
        text = "\n".join(format_transaction(t) for t in res.transactions)
        ledger = parse_text(text)
        again = build_transactions(self.rows, "Assets:Bank", "TRY", ledger, self.rules)
        self.assertEqual(again.transactions, [])
        self.assertEqual({why for _, why in again.duplicates}, {"already imported"})

    def test_overlapping_statement_adds_only_new_rows(self):
        first = build_transactions(self.rows[:2], "Assets:Bank", "TRY", rules=self.rules)
        ledger = parse_text("\n".join(format_transaction(t) for t in first.transactions))
        second = build_transactions(self.rows, "Assets:Bank", "TRY", ledger, self.rules)
        self.assertEqual(len(second.transactions), 1)

    def test_manually_entered_transaction_not_duplicated(self):
        ledger = parse_text('2026-01-05 * "Migros (typed by hand)"\n  Assets:Bank -1234.50 TRY\n  Expenses:Groceries\n')
        res = build_transactions(self.rows, "Assets:Bank", "TRY", ledger, self.rules)
        self.assertEqual(len(res.transactions), 2)
        self.assertEqual(res.duplicates[0][1], "matches an entry you already recorded")

    def test_manual_match_consumes_one_row_only(self):
        ledger = parse_text('2026-01-06 * "x"\n  Assets:Bank -1234.50 TRY\n  Expenses:Groceries\n')
        res = build_transactions(self.rows, "Assets:Bank", "TRY", ledger, self.rules)
        # two identical rows on the 6th? only one is on the 6th with that amount; the 5th is separate
        self.assertEqual(len(res.duplicates), 1)

    def test_zero_amount_skipped(self):
        data = "date,description,amount\n2026-01-01,Free,0\n2026-01-02,Paid,-1\n"
        _, rows, _ = read_statement(data.encode())
        res = build_transactions(rows, "Assets:Bank", "USD")
        self.assertEqual(len(res.transactions), 1)
        self.assertEqual(res.skipped, [(2, "zero amount")])

    def test_rule_payee_and_tags_applied(self):
        rules, _ = parse_rules('/migros/ => Expenses:Groceries payee="Migros" #food\n')
        res = build_transactions(self.rows, "Assets:Bank", "TRY", rules=rules)
        self.assertEqual((res.transactions[0].payee, res.transactions[0].tags), ("Migros", ("food",)))

    def test_generated_transactions_balance_and_parse_back(self):
        res = build_transactions(self.rows, "Assets:Bank", "TRY", rules=self.rules)
        text = "\n\n".join(format_transaction(t) for t in res.transactions)
        led = parse_text(text)
        self.assertEqual(led.issues, [])
        self.assertTrue(all(not t.imbalance() for t in led.transactions))

    def test_balance_assertion_from_statement(self):
        res = build_transactions(self.rows, "Assets:Bank", "TRY", rules=self.rules, assert_balance=True)
        self.assertEqual((res.assertion.date, res.assertion.number), (D(2026, 1, 7), Decimal("33765.50")))

    def test_balance_assertion_newest_first_file(self):
        rows = list(reversed(self.rows))
        res = build_transactions(rows, "Assets:Bank", "TRY", rules=self.rules, assert_balance=True)
        self.assertEqual(res.assertion.number, Decimal("33765.50"))

    def test_statement_text_cannot_inject_ledger_syntax(self):
        data = 'date,description,amount\n2026-01-01,"evil""\n2030-01-01 * ""x",-5\n'
        try:
            _, rows, _ = read_statement(data.encode())
        except StatementError:
            return
        res = build_transactions(rows, "Assets:Bank", "USD")
        text = "\n\n".join(format_transaction(t) for t in res.transactions)
        led = parse_text(text)
        self.assertEqual(len(led.transactions), len(res.transactions))


if __name__ == "__main__":
    unittest.main()
