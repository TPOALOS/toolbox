import datetime as dt
import os
import unittest
from decimal import Decimal

from pocketledger.model import LedgerError, valid_account
from pocketledger.parser import (ParseError, format_ledger, format_transaction, parse_date, parse_file,
                                 parse_text, tokenize)
from tests.helpers import SMALL, TempDir, small_ledger, write


def errors(text):
    return [i for i in parse_text(text).issues if i.severity == "error"]


class TokenizerTests(unittest.TestCase):
    def test_words_and_strings(self):
        toks = tokenize('2026-01-01 * "A B" "c" #t')
        self.assertEqual([t.text for t in toks], ["2026-01-01", "*", "A B", "c", "#t"])
        self.assertEqual([t.quoted for t in toks], [False, False, True, True, False])

    def test_escaped_quote(self):
        self.assertEqual(tokenize(r'"say \"hi\""')[0].text, 'say "hi"')

    def test_comment_stops_parsing(self):
        self.assertEqual([t.text for t in tokenize("a b ; c d")], ["a", "b"])

    def test_semicolon_inside_string_kept(self):
        self.assertEqual(tokenize('"a;b"')[0].text, "a;b")

    def test_unterminated_string(self):
        with self.assertRaises(ParseError):
            tokenize('"abc')


class AccountNameTests(unittest.TestCase):
    def test_valid(self):
        for name in ("Assets:Bank", "Expenses:Food:Eating-Out", "Income:Salary_2026", "Assets:Ücret"):
            self.assertTrue(valid_account(name), name)

    def test_invalid(self):
        for name in ("Assets", "Bank:Assets", "assets:bank", "Assets:bank", "Assets::X", "Assets:A B",
                     "Assets:A/B", "Expenses:", ""):
            self.assertFalse(valid_account(name), name)


class DateTests(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(parse_date("2026-01-31"), dt.date(2026, 1, 31))
        self.assertEqual(parse_date("2026/1/5"), dt.date(2026, 1, 5))

    def test_invalid(self):
        for bad in ("2026-02-30", "31-01-2026", "2026-13-01", "hello"):
            with self.assertRaises(ParseError):
                parse_date(bad)


class ParsingTests(unittest.TestCase):
    def test_counts(self):
        led = small_ledger()
        self.assertEqual(len(led.transactions), 5)
        self.assertEqual(len(led.opens), 7)
        self.assertEqual(len(led.prices), 2)
        self.assertEqual(led.options["reporting_currency"], "TRY")
        self.assertEqual(led.issues, [])

    def test_header_fields(self):
        t = small_ledger().transactions[2]
        self.assertEqual((t.payee, t.narration, t.tags, t.flag), ("Migros", "shopping", ("food",), "*"))
        self.assertEqual(t.date, dt.date(2026, 1, 5))

    def test_single_string_is_payee(self):
        t = parse_text('2026-01-01 * "Cafe"\n  Expenses:Food 1 USD\n  Assets:Cash\n').transactions[0]
        self.assertEqual((t.payee, t.narration), ("Cafe", ""))

    def test_flag_default_and_bang(self):
        led = parse_text('2026-01-01 "A"\n  Expenses:X 1 USD\n  Assets:C\n2026-01-02 ! "B"\n  Expenses:X 1 USD\n  Assets:C\n')
        self.assertEqual([t.flag for t in led.transactions], ["*", "!"])

    def test_links(self):
        t = parse_text('2026-01-01 * "A" ^trip-1\n  Expenses:X 1 USD\n  Assets:C\n').transactions[0]
        self.assertEqual(t.links, ("trip-1",))

    def test_elided_posting_resolved(self):
        t = small_ledger().transactions[2]
        got = [(p.account, p.number) for p in t.resolved()]
        self.assertEqual(got, [("Expenses:Food", Decimal("200.00")), ("Liabilities:Card", Decimal("-200.00"))])

    def test_price_annotation_balances(self):
        t = small_ledger().transactions[4]
        self.assertEqual(t.postings[0].price, (Decimal("30"), "TRY"))
        resolved = t.resolved()
        self.assertEqual((resolved[1].number, resolved[1].currency), (Decimal("-3000.00"), "TRY"))
        self.assertEqual(t.imbalance(), {})

    def test_elided_posting_across_currencies(self):
        txt = "2026-01-01 * \"X\"\n  Assets:A 10 USD\n  Assets:B 5 EUR\n  Assets:C\n"
        res = parse_text(txt).transactions[0].resolved()
        self.assertEqual([(p.account, p.number, p.currency) for p in res][2:],
                         [("Assets:C", Decimal("-5"), "EUR"), ("Assets:C", Decimal("-10"), "USD")])

    def test_two_elided_postings_is_an_error(self):
        led = parse_text('2026-01-01 * "X"\n  Assets:A 10 USD\n  Assets:B\n  Assets:C\n')
        with self.assertRaises(LedgerError):
            led.transactions[0].resolved()

    def test_thousands_separator_and_signs(self):
        t = parse_text('2026-01-01 * "X"\n  Assets:A  -1,234.50 TRY\n  Assets:B  +1234.50 TRY\n').transactions[0]
        self.assertEqual([p.number for p in t.postings], [Decimal("-1234.50"), Decimal("1234.50")])

    def test_currency_attached_to_number(self):
        t = parse_text('2026-01-01 * "X"\n  Assets:A  5USD\n  Assets:B  -5USD\n').transactions[0]
        self.assertEqual(t.postings[0].currency, "USD")

    def test_default_currency_option(self):
        led = parse_text('option "default_currency" "EUR"\n2026-01-01 * "X"\n  Assets:A  5\n  Assets:B\n')
        self.assertEqual(led.transactions[0].postings[0].currency, "EUR")

    def test_missing_currency_without_default(self):
        self.assertTrue(errors('2026-01-01 * "X"\n  Assets:A  5\n  Assets:B\n'))

    def test_comments_and_blank_lines(self):
        txt = ('; header\n# another\n\n2026-01-01 * "X" ; trailing\n  ; inside\n  Expenses:Y 1 USD ; note\n'
               '  Assets:C\n')
        led = parse_text(txt)
        self.assertEqual(led.issues, [])
        self.assertEqual(len(led.transactions), 1)

    def test_metadata_on_transaction_and_posting(self):
        txt = ('2026-01-01 * "X"\n  invoice: "A-17"\n  Expenses:Y 1 USD\n    import_id: abc123\n  Assets:C\n')
        t = parse_text(txt).transactions[0]
        self.assertEqual(t.meta, {"invoice": "A-17"})
        self.assertEqual(t.postings[0].meta, {"import_id": "abc123"})

    def test_unicode_payee_roundtrip(self):
        txt = '2026-01-01 * "Çiğköfte Ağa" "öğle"\n  Expenses:Yemek 1 TRY\n  Assets:Nakit\n'
        t = parse_text(txt).transactions[0]
        self.assertEqual(t.payee, "Çiğköfte Ağa")

    def test_directives(self):
        led = parse_text('2026-01-01 open Assets:A USD,EUR\n2026-02-01 close Assets:A\n'
                         '2026-01-01 price EUR 1.1 USD\n2026-03-01 balance Assets:A 5.00 USD\n'
                         'budget Expenses:Food 100 USD weekly\n')
        self.assertEqual(led.opens["Assets:A"].currencies, ("USD", "EUR"))
        self.assertEqual(led.closes["Assets:A"], dt.date(2026, 2, 1))
        self.assertEqual(led.prices[0].rate, Decimal("1.1"))
        self.assertEqual(led.assertions[0].number, Decimal("5.00"))
        self.assertEqual(led.budgets[0].period, "weekly")

    def test_budget_monthly_scaling(self):
        led = parse_text("budget Expenses:A 1200 USD yearly\nbudget Expenses:B 300 USD quarterly\n"
                         "budget Expenses:C 100 USD\n")
        self.assertEqual([b.monthly() for b in led.budgets], [Decimal(100), Decimal(100), Decimal(100)])


class ErrorTests(unittest.TestCase):
    def test_bad_date(self):
        self.assertEqual(len(errors("2026-02-30 * \"x\"\n  Assets:A 1 USD\n")), 1)

    def test_bad_account_skips_transaction(self):
        led = parse_text('2026-01-01 * "x"\n  Bank 1 USD\n  Assets:B -1 USD\n')
        self.assertEqual(led.transactions, [])
        self.assertTrue(led.errors)

    def test_stray_indent(self):
        self.assertTrue(errors("  Assets:A 1 USD\n"))

    def test_transaction_without_postings(self):
        self.assertTrue(errors('2026-01-01 * "x"\n'))

    def test_unquoted_string_in_header(self):
        self.assertTrue(errors("2026-01-01 * Migros\n  Assets:A 1 USD\n  Assets:B\n"))

    def test_three_strings(self):
        self.assertTrue(errors('2026-01-01 * "a" "b" "c"\n  Assets:A 1 USD\n  Assets:B\n'))

    def test_duplicate_open(self):
        self.assertTrue(errors("2026-01-01 open Assets:A\n2026-01-02 open Assets:A\n"))

    def test_bad_budget(self):
        for line in ("budget Foo:Bar 10 USD", "budget Expenses:A -5 USD", "budget Expenses:A 5 USD fortnightly",
                     "budget Expenses:A"):
            self.assertTrue(errors(line + "\n"), line)

    def test_bad_price(self):
        self.assertTrue(errors("2026-01-01 price USD 0 TRY\n"))
        self.assertTrue(errors("2026-01-01 price USD\n"))

    def test_error_does_not_stop_later_lines(self):
        led = parse_text('2026-02-30 * "bad"\n  Assets:A 1 USD\n2026-01-01 * "ok"\n  Assets:A 1 USD\n  Assets:B\n')
        self.assertEqual(len(led.errors), 1)
        self.assertEqual(len(led.transactions), 1)

    def test_error_reports_line_number(self):
        led = parse_text('\n\n2026-02-30 * "bad"\n')
        self.assertEqual(led.errors[0].line, 3)

    def test_unterminated_string_reported(self):
        self.assertTrue(errors('2026-01-01 * "oops\n  Assets:A 1 USD\n'))

    def test_bad_price_annotation(self):
        self.assertTrue(errors('2026-01-01 * "x"\n  Assets:A 1 USD @\n  Assets:B\n'))
        self.assertTrue(errors('2026-01-01 * "x"\n  Assets:A 1 USD @ -3 TRY\n  Assets:B\n'))


class IncludeTests(unittest.TestCase):
    def test_include_relative(self):
        with TempDir() as d:
            write(os.path.join(d, "sub.ledger"), '2026-01-02 * "in sub"\n  Expenses:A 1 USD\n  Assets:B\n')
            write(os.path.join(d, "main.ledger"),
                  '2026-01-01 * "main"\n  Expenses:A 1 USD\n  Assets:B\ninclude "sub.ledger"\n')
            led = parse_file(os.path.join(d, "main.ledger"))
            self.assertEqual(led.issues, [])
            self.assertEqual([t.payee for t in led.transactions], ["main", "in sub"])

    def test_include_cycle(self):
        with TempDir() as d:
            write(os.path.join(d, "a.ledger"), 'include "b.ledger"\n')
            write(os.path.join(d, "b.ledger"), 'include "a.ledger"\n')
            led = parse_file(os.path.join(d, "a.ledger"))
            self.assertTrue(any("cycle" in i.message for i in led.errors))

    def test_include_outside_root_refused(self):
        with TempDir() as d, TempDir() as other:
            write(os.path.join(other, "secret.ledger"), '2026-01-01 * "x"\n  Expenses:A 1 USD\n  Assets:B\n')
            os.mkdir(os.path.join(d, "root"))
            write(os.path.join(d, "root", "main.ledger"), 'include "%s"\ninclude "../x.ledger"\n' %
                  os.path.join(other, "secret.ledger"))
            led = parse_file(os.path.join(d, "root", "main.ledger"))
            self.assertEqual(led.transactions, [])
            self.assertEqual(len(led.errors), 2)
            self.assertTrue(all("outside" in i.message for i in led.errors))

    def test_symlink_escape_refused(self):
        with TempDir() as d, TempDir() as other:
            target = write(os.path.join(other, "secret.ledger"), '2026-01-01 * "x"\n  Expenses:A 1 USD\n  Assets:B\n')
            os.mkdir(os.path.join(d, "root"))
            os.symlink(target, os.path.join(d, "root", "link.ledger"))
            write(os.path.join(d, "root", "main.ledger"), 'include "link.ledger"\n')
            led = parse_file(os.path.join(d, "root", "main.ledger"))
            self.assertEqual(led.transactions, [])
            self.assertTrue(led.errors)

    def test_missing_include(self):
        with TempDir() as d:
            write(os.path.join(d, "main.ledger"), 'include "nope.ledger"\n')
            led = parse_file(os.path.join(d, "main.ledger"))
            self.assertTrue(led.errors)

    def test_errors_in_include_name_the_file(self):
        with TempDir() as d:
            write(os.path.join(d, "bad.ledger"), "garbage\n")
            write(os.path.join(d, "main.ledger"), 'include "bad.ledger"\n')
            led = parse_file(os.path.join(d, "main.ledger"))
            self.assertTrue(led.errors[0].file.endswith("bad.ledger"))


class WriterTests(unittest.TestCase):
    def test_roundtrip_is_stable(self):
        once = format_ledger(small_ledger())
        again = format_ledger(parse_text(once))
        self.assertEqual(once, again)

    def test_roundtrip_preserves_transactions(self):
        a = small_ledger()
        b = parse_text(format_ledger(a))
        self.assertEqual(b.issues, [])
        self.assertEqual(len(a.transactions), len(b.transactions))
        for x, y in zip(a.sorted_transactions(), b.sorted_transactions()):
            self.assertEqual((x.date, x.payee, x.narration, x.tags), (y.date, y.payee, y.narration, y.tags))
            self.assertEqual([(p.account, p.number, p.currency, p.price) for p in x.postings],
                             [(p.account, p.number, p.currency, p.price) for p in y.postings])

    def test_quotes_escaped(self):
        txt = format_transaction(parse_text('2026-01-01 * "Say \\"hi\\""\n  Expenses:A 1 USD\n  Assets:B\n')
                                 .transactions[0])
        self.assertIn('"Say \\"hi\\""', txt)
        self.assertEqual(parse_text(txt + "\n").transactions[0].payee, 'Say "hi"')

    def test_sorted_by_date(self):
        txt = ('2026-02-01 * "b"\n  Expenses:A 1 USD\n  Assets:B\n2026-01-01 * "a"\n  Expenses:A 1 USD\n  Assets:B\n')
        out = format_ledger(parse_text(txt))
        self.assertLess(out.index('"a"'), out.index('"b"'))

    def test_metadata_roundtrip(self):
        txt = '2026-01-01 * "X"\n  Expenses:Y 1 USD\n    import_id: "abc"\n  Assets:C\n'
        out = format_ledger(parse_text(txt))
        self.assertEqual(parse_text(out).transactions[0].postings[0].meta, {"import_id": "abc"})

    def test_decimal_places_preserved(self):
        out = format_ledger(parse_text('2026-01-01 * "X"\n  Assets:A 5.10 USD\n  Assets:B -5.10 USD\n'))
        self.assertIn("5.10 USD", out)


if __name__ == "__main__":
    unittest.main()
