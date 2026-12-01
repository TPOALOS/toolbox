import unittest
from decimal import Decimal

from pocketledger.money import (detect_decimal, exponent, fmt_money, fmt_num, normalize_text,
                                parse_amount, plain, quantize, tolerance)


class ParseAmountTests(unittest.TestCase):
    def test_plain_integers_and_decimals(self):
        self.assertEqual(parse_amount("12"), Decimal("12"))
        self.assertEqual(parse_amount("12.5"), Decimal("12.5"))
        self.assertEqual(parse_amount(".5"), Decimal("0.5"))

    def test_us_style(self):
        self.assertEqual(parse_amount("1,234.56"), Decimal("1234.56"))
        self.assertEqual(parse_amount("1,234,567.89"), Decimal("1234567.89"))

    def test_european_style(self):
        self.assertEqual(parse_amount("1.234,56"), Decimal("1234.56"))
        self.assertEqual(parse_amount("1.234.567,89"), Decimal("1234567.89"))
        self.assertEqual(parse_amount("12,5"), Decimal("12.5"))

    def test_single_separator_with_three_digits_is_thousands(self):
        self.assertEqual(parse_amount("1,234"), Decimal("1234"))
        self.assertEqual(parse_amount("1.234"), Decimal("1234"))

    def test_leading_zero_three_digits_is_decimal(self):
        self.assertEqual(parse_amount("0,125"), Decimal("0.125"))
        self.assertEqual(parse_amount("0.125"), Decimal("0.125"))

    def test_explicit_decimal_mark_overrides_guess(self):
        self.assertEqual(parse_amount("1.234", decimal="."), Decimal("1.234"))
        self.assertEqual(parse_amount("1,234", decimal=","), Decimal("1.234"))

    def test_negative_forms(self):
        self.assertEqual(parse_amount("-5.00"), Decimal("-5.00"))
        self.assertEqual(parse_amount("(5.00)"), Decimal("-5.00"))
        self.assertEqual(parse_amount("5.00-"), Decimal("-5.00"))
        self.assertEqual(parse_amount("−5.00"), Decimal("-5.00"))

    def test_plus_sign_and_symbols(self):
        self.assertEqual(parse_amount("+7.5"), Decimal("7.5"))
        self.assertEqual(parse_amount("$1,000.00"), Decimal("1000.00"))
        self.assertEqual(parse_amount("1.000,00 TL"), Decimal("1000.00"))
        self.assertEqual(parse_amount("EUR 12,50"), Decimal("12.50"))
        self.assertEqual(parse_amount("-€ 3.20"), Decimal("-3.20"))

    def test_unicode_spaces(self):
        self.assertEqual(parse_amount("1 234,50"), Decimal("1234.50"))
        self.assertEqual(parse_amount("1 234,50"), Decimal("1234.50"))

    def test_garbage_rejected(self):
        for bad in ("", "   ", "abc", "--", ".", ",", "1.2.3,4,5.6x", "NaN", "Infinity", "1e5"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_amount(bad)

    def test_inconsistent_with_forced_mark_rejected(self):
        with self.assertRaises(ValueError):
            parse_amount("1.2.3", decimal=".")

    def test_never_returns_float(self):
        self.assertIsInstance(parse_amount("0.1"), Decimal)
        self.assertEqual(parse_amount("0.1") + parse_amount("0.2"), Decimal("0.3"))


class DetectDecimalTests(unittest.TestCase):
    def test_comma_file(self):
        self.assertEqual(detect_decimal(["1.234,56", "3,5", "10,00"]), ",")

    def test_dot_file(self):
        self.assertEqual(detect_decimal(["1,234.56", "3.5"]), ".")

    def test_ambiguous_only_thousands_style(self):
        self.assertIsNone(detect_decimal(["1,234", "5,678"]))

    def test_conflicting_evidence(self):
        self.assertIsNone(detect_decimal(["1,5", "2.5"]))

    def test_multiple_separators_imply_other_is_decimal(self):
        self.assertEqual(detect_decimal(["1.234.567"]), ",")

    def test_ignores_junk(self):
        self.assertEqual(detect_decimal(["n/a", "", "4,20"]), ",")


class FormatTests(unittest.TestCase):
    def test_exponents(self):
        self.assertEqual(exponent("USD"), 2)
        self.assertEqual(exponent("jpy"), 0)
        self.assertEqual(exponent("KWD"), 3)

    def test_quantize_bankers_rounding(self):
        self.assertEqual(quantize(Decimal("2.675"), "USD"), Decimal("2.68"))
        self.assertEqual(quantize(Decimal("2.665"), "USD"), Decimal("2.66"))
        self.assertEqual(quantize(Decimal("1234.5"), "JPY"), Decimal("1234"))

    def test_tolerance_is_half_unit(self):
        self.assertEqual(tolerance("USD"), Decimal("0.005"))
        self.assertEqual(tolerance("JPY"), Decimal("0.5"))

    def test_fmt_num_groups(self):
        self.assertEqual(fmt_num(Decimal("1234567.891"), "USD"), "1,234,567.89")
        self.assertEqual(fmt_num(Decimal("-1234.5"), "USD"), "-1,234.50")
        self.assertEqual(fmt_num(Decimal("1234.5"), "USD", group=False), "1234.50")

    def test_fmt_num_no_negative_zero(self):
        self.assertEqual(fmt_num(Decimal("-0.001"), "USD"), "0.00")

    def test_fmt_money(self):
        self.assertEqual(fmt_money(Decimal("5"), "TRY"), "5.00 TRY")
        self.assertEqual(fmt_money(Decimal("5")), "5.00")

    def test_plain_no_exponent(self):
        self.assertEqual(plain(Decimal("1E+3")), "1000")
        self.assertEqual(plain(Decimal("-0")), "0")
        self.assertEqual(plain(Decimal("0.00000001")), "0.00000001")


class NormalizeTests(unittest.TestCase):
    def test_turkish_letters(self):
        self.assertEqual(normalize_text("MAAŞ ÖDEMESİ ıİ"), "maas odemesi ii")

    def test_accents_and_case(self):
        self.assertEqual(normalize_text("Café  Crème"), "cafe creme")

    def test_empty(self):
        self.assertEqual(normalize_text(""), "")
        self.assertEqual(normalize_text(None), "")


if __name__ == "__main__":
    unittest.main()
