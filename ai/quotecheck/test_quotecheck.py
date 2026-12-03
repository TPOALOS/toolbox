import io
import json
import os
import tempfile
import unittest

import quotecheck as qc

SOURCE = """Chapter 1

The committee decided that the bridge would be closed for repairs
until the end of March, and that ferries would carry passengers instead.

İstanbul'un tarihî yarımadası, UNESCO Dünya Mirası Listesi'nde yer alıyor.
"""


def sources(text=SOURCE):
    s = qc.Sources()
    s.add("report.txt", text)
    return s


class QuoteTests(unittest.TestCase):
    def test_kinds_of_quotes(self):
        a = ('It says "the bridge would be closed for repairs" and “ferries would carry passengers instead”, '
             "but «no word about trains at all here». Short \"two words\" are skipped. It's fine, isn't it.\n"
             "> until the end of March,\n> and that ferries would\n")
        self.assertEqual(qc.quotes(a), ["the bridge would be closed for repairs", "ferries would carry passengers instead",
                                        "no word about trains at all here", "until the end of March, and that ferries would"])

    def test_the_same_quote_once(self):
        self.assertEqual(len(qc.quotes('"one two three four" and “One two, three four”')), 1)


class FindTests(unittest.TestCase):
    def test_word_for_word_across_lines_and_case(self):
        status, score, at, _ = sources().find("The bridge would be closed for repairs until the end of March")
        self.assertEqual((status, score, at), ("found", 1.0, "report.txt:3"))

    def test_turkish_letters(self):
        self.assertEqual(sources().find("istanbul'un tarihi yarımadası, unesco dünya mirası")[0], "found")
        self.assertEqual(sources().find("İSTANBUL'UN TARİHÎ YARIMADASI")[0], "found")

    def test_nearly(self):
        status, score, at, passage = sources().find("the bridge will be closed for repairs until the end of March")
        self.assertEqual((status, at), ("close", "report.txt:3"))
        self.assertTrue(0.85 <= score < 1)

    def test_missing(self):
        status, score, _, _ = sources().find("the tunnel was opened again in early May for all cars")
        self.assertEqual(status, "missing")
        self.assertEqual(sources().find("words that appear nowhere at all")[0], "missing")


class CliTests(unittest.TestCase):
    def test_report_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "docs")
            os.mkdir(src)
            with open(os.path.join(src, "report.md"), "w", encoding="utf-8") as fh:
                fh.write(SOURCE)
            answer = 'The report says "the bridge would be closed for repairs" and "trains will run every ten minutes".'
            out = io.StringIO()
            code = qc.main(["-", "-s", src, "--json"], stdin=io.StringIO(answer), out=out)
            r = json.loads(out.getvalue())
            self.assertEqual(code, 1)
            self.assertEqual([q["status"] for q in r["quotes"]], ["found", "missing"])
            self.assertTrue(r["quotes"][0]["at"].endswith("report.md:3"))
            out = io.StringIO()
            self.assertEqual(qc.main(["-", "-s", src], stdin=io.StringIO('Only "the bridge would be closed for repairs".'), out=out), 0)
            self.assertIn("1 found", out.getvalue())
            self.assertEqual(qc.main(["-", "-s", os.path.join(d, "none")], stdin=io.StringIO("x"), out=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
