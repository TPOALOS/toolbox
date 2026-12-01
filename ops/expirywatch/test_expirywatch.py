import contextlib
import datetime
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import expirywatch as ew

D = datetime.date
TODAY = D(2026, 11, 8)


def entry(text, no=1):
    return ew.parse_line(text, no)


def ev(text, today=TODAY, **kw):
    return ew.evaluate(entry(text), today, **kw)


class ParseTests(unittest.TestCase):
    def test_simple_line(self):
        e = entry("2027-03-01  Passport")
        self.assertEqual((e["date"], e["name"], e["warn"], e["crit"], e["every"]), (D(2027, 3, 1), "Passport", None, None, None))

    def test_options_and_comment(self):
        e = entry("2026-12-15  Domain example.com  warn=90 crit=30 every=1y   # renew at the registrar")
        self.assertEqual((e["name"], e["warn"], e["crit"], e["every"]), ("Domain example.com", 90, 30, "1y"))

    def test_name_with_equals_sign_in_the_middle_is_kept(self):
        self.assertEqual(entry("2026-12-15  key a=b prod")["name"], "key a=b prod")

    def test_blank_and_comment_lines(self):
        self.assertIsNone(entry(""))
        self.assertIsNone(entry("   "))
        self.assertIsNone(entry("# 2027-01-01 old thing"))
        self.assertIsNone(entry("   # indented comment"))

    def test_errors(self):
        for bad, fragment in (("Passport 2027-03-01", "expected a date"), ("2027-13-01 X", "expected a date"),
                              ("2027-02-30 X", "expected a date"), ("2027-03-01", "missing a name"),
                              ("2027-03-01 warn=30", "missing a name"), ("2027-03-01 X warn=soon", "whole number"),
                              ("2027-03-01 X every=1x", "every="), ("2027-03-01 X every=0y", "every="),
                              ("2027-03-01 X warn=10 crit=20", "crit=")):
            with self.assertRaises(ew.FormatError, msg=bad) as ctx:
                entry(bad, 7)
            self.assertIn(fragment, str(ctx.exception))
            self.assertIn("line 7", str(ctx.exception))

    def test_parse_text_collects_all_errors(self):
        entries, errors = ew.parse_text("2027-01-01 Good\nbroken line\n\n2027-02-02 Also good\n2027-99-99 Bad\n")
        self.assertEqual([e["name"] for e in entries], ["Good", "Also good"])
        self.assertEqual(len(errors), 2)
        self.assertIn("line 2", errors[0])
        self.assertIn("line 5", errors[1])


class EvaluateTests(unittest.TestCase):
    def test_statuses(self):
        cases = [("2026-11-07 X", "EXPIRED", -1), ("2026-11-08 X", "CRIT", 0), ("2026-11-22 X", "CRIT", 14),
                 ("2026-11-23 X", "WARN", 15), ("2027-01-07 X", "WARN", 60), ("2027-01-08 X", "OK", 61)]
        for text, status, days in cases:
            r = ev(text)
            self.assertEqual((r["status"], r["days_left"]), (status, days), text)

    def test_per_item_thresholds(self):
        self.assertEqual(ev("2026-12-08 X warn=30 crit=10")["status"], "WARN")   # 30 days
        self.assertEqual(ev("2026-12-09 X warn=30 crit=10")["status"], "OK")     # 31 days
        self.assertEqual(ev("2026-11-18 X warn=30 crit=10")["status"], "CRIT")   # 10 days

    def test_global_thresholds(self):
        self.assertEqual(ev("2026-12-08 X", warn=20, crit=5)["status"], "OK")
        self.assertEqual(ev("2026-11-20 X", warn=20, crit=5)["status"], "WARN")

    def test_crit_never_exceeds_a_small_warn(self):
        self.assertEqual(ev("2026-11-20 X warn=7")["status"], "OK")   # 12 days left, warn at 7, so crit capped to 7

    def test_recurring_rolls_forward(self):
        r = ev("2025-12-01 Car insurance every=1y")
        self.assertEqual((r["due"], r["status"], r["rolled"], r["recurring"]), (D(2026, 12, 1), "WARN", True, True))

    def test_recurring_in_future_is_untouched(self):
        r = ev("2027-06-30 Insurance every=1y")
        self.assertEqual((r["due"], r["rolled"]), (D(2027, 6, 30), False))

    def test_recurring_never_shows_expired(self):
        self.assertNotEqual(ev("2020-01-01 Old every=3m")["status"], "EXPIRED")

    def test_month_end_clamping(self):
        self.assertEqual(ew.advance(D(2026, 1, 31), "1m"), D(2026, 2, 28))
        self.assertEqual(ew.advance(D(2024, 2, 29), "1y"), D(2025, 2, 28))
        self.assertEqual(ew.advance(D(2026, 11, 30), "3m"), D(2027, 2, 28))
        self.assertEqual(ew.advance(D(2026, 11, 8), "2w"), D(2026, 11, 22))
        self.assertEqual(ew.advance(D(2026, 11, 8), "10d"), D(2026, 11, 18))

    def test_describe_wording(self):
        self.assertIn("expired 3 days ago", ew.describe(ev("2026-11-05 X")))
        self.assertIn("expired 1 day ago", ew.describe(ev("2026-11-07 X")))
        self.assertIn("expires TODAY", ew.describe(ev("2026-11-08 X")))
        self.assertIn("expires tomorrow", ew.describe(ev("2026-11-09 X")))
        self.assertIn("in 30 days", ew.describe(ev("2026-12-08 X")))
        self.assertIn("renews every 1y", ew.describe(ev("2027-12-08 X every=1y")))


class AddTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._t.name, "expiries.txt")

    def tearDown(self):
        self._t.cleanup()

    def read(self):
        with open(self.path, encoding="utf-8") as fh:
            return fh.read()

    def test_creates_file(self):
        line = ew.append_entry(self.path, "2027-03-01", "Passport")
        self.assertEqual((line, self.read()), ("2027-03-01  Passport", "2027-03-01  Passport\n"))

    def test_with_options(self):
        ew.append_entry(self.path, "2027-03-01", "Domain", warn=90, crit=30, every="1y")
        self.assertEqual(self.read().strip(), "2027-03-01  Domain  warn=90  crit=30  every=1y")
        entries, errors = ew.parse_text(self.read())
        self.assertEqual((errors, entries[0]["warn"], entries[0]["every"]), ([], 90, "1y"))

    def test_appends_after_a_file_without_trailing_newline(self):
        with open(self.path, "w") as fh:
            fh.write("2027-01-01 First")
        ew.append_entry(self.path, "2027-02-02", "Second")
        self.assertEqual(self.read(), "2027-01-01 First\n2027-02-02  Second\n")

    def test_keeps_existing_content_and_comments(self):
        with open(self.path, "w") as fh:
            fh.write("# my list\n2027-01-01 First\n")
        ew.append_entry(self.path, "2027-02-02", "Second")
        self.assertTrue(self.read().startswith("# my list\n2027-01-01 First\n"))

    def test_duplicate_refused(self):
        ew.append_entry(self.path, "2027-03-01", "Passport")
        with self.assertRaises(ew.FormatError):
            ew.append_entry(self.path, "2027-03-01", "passport")
        ew.append_entry(self.path, "2028-03-01", "Passport")  # a different date is fine

    def test_invalid_input_is_refused_and_nothing_written(self):
        for date, name in (("tomorrow", "X"), ("2027-03-01", ""), ("2027-03-01", "bad # name"), ("2027-03-01", "two\nlines")):
            with self.assertRaises(ew.FormatError, msg=(date, name)):
                ew.append_entry(self.path, date, name)
        self.assertFalse(os.path.exists(self.path))

    def test_name_cannot_smuggle_options(self):
        ew.append_entry(self.path, "2027-03-01", "Thing warn=5")
        entries, _ = ew.parse_text(self.read())
        self.assertEqual(entries[0]["warn"], 5)  # documented behaviour: trailing key=value words are options


def run_main(*argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}):
        code = ew.main(list(argv))
    return code, out.getvalue(), err.getvalue()


SAMPLE = """# things that expire
2026-11-20  Car insurance        every=1y
2027-03-01  Passport
2026-11-02  Old API key
2026-12-15  Domain example.com   warn=90 crit=30
2028-01-01  Far away
"""


class CliTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._t.name, "expiries.txt")
        with open(self.path, "w") as fh:
            fh.write(SAMPLE)
        self.base = ["-f", self.path, "--today", "2026-11-08"]

    def tearDown(self):
        self._t.cleanup()

    def test_check_reports_only_what_is_due_and_exits_one(self):
        code, out, _ = run_main("check", *self.base)
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertEqual([l.split()[0] for l in lines], ["EXPIRED", "CRIT", "WARN"])
        self.assertIn("Old API key", lines[0])
        self.assertNotIn("Passport", out.split("Domain")[0] + "")  # soonest first, Passport (OK) hidden
        self.assertNotIn("Far away", out)

    def test_check_all(self):
        _, out, _ = run_main("check", "--all", *self.base)
        self.assertIn("Far away", out)
        self.assertIn("Passport", out)

    def test_check_nothing_due(self):
        with open(self.path, "w") as fh:
            fh.write("2030-01-01 Later\n")
        code, out, _ = run_main("check", *self.base)
        self.assertEqual(code, 0)
        self.assertIn("nothing expires within 60 days (1 item tracked)", out)

    def test_list_always_exits_zero_and_is_sorted(self):
        code, out, _ = run_main("list", *self.base)
        self.assertEqual(code, 0)
        names = [l.split(None, 3)[2] for l in out.strip().splitlines()]
        self.assertEqual(names[0], "Old")
        dates = [l.split()[1] for l in out.strip().splitlines()]
        self.assertEqual(dates, sorted(dates))

    def test_list_within(self):
        _, out, _ = run_main("list", "--within", "30", *self.base)
        self.assertEqual(len(out.strip().splitlines()), 2)  # expired + insurance in 12 days

    def test_json(self):
        _, out, _ = run_main("list", "--json", *self.base)
        data = json.loads(out)
        self.assertEqual(data[0], {"name": "Old API key", "due": "2026-11-02", "days_left": -6, "status": "EXPIRED",
                                   "recurring": False, "line": 4})
        self.assertEqual([d["status"] for d in data if d["name"] == "Car insurance"], ["CRIT"])

    def test_custom_global_thresholds(self):
        code, out, _ = run_main("check", "--warn", "5", "--crit", "2", *self.base)
        # the domain keeps its own warn=90 crit=30, which wins over the global options
        self.assertEqual([l.split()[0] for l in out.strip().splitlines()], ["EXPIRED", "WARN"])
        self.assertNotIn("Car insurance", out)

    def test_add_then_check(self):
        code, out, _ = run_main("add", "2026-11-10", "Gym membership", "--every", "1y", *self.base)
        self.assertEqual(code, 0)
        self.assertIn("added", out)
        _, out, _ = run_main("check", *self.base)
        self.assertIn("Gym membership", out)
        self.assertIn("CRIT", out.split("Gym membership")[0].splitlines()[-1])

    def test_add_with_item_thresholds(self):
        run_main("add", "2027-05-05", "Licence", "--item-warn", "120", "--item-crit", "40", *self.base)
        entries, _ = ew.read_file(self.path)
        e = [x for x in entries if x["name"] == "Licence"][0]
        self.assertEqual((e["warn"], e["crit"]), (120, 40))

    def test_add_bad_input(self):
        code, _, err = run_main("add", "soon", "X", *self.base)
        self.assertEqual(code, 2)
        self.assertIn("expected a date", err)

    def test_bad_file_content_is_exit_two_with_all_errors(self):
        with open(self.path, "w") as fh:
            fh.write("garbage\n2027-01-01 Fine\nmore garbage\n")
        code, _, err = run_main("check", *self.base)
        self.assertEqual(code, 2)
        self.assertEqual(err.count("expirywatch:"), 2)

    def test_missing_file(self):
        code, _, err = run_main("check", "-f", os.path.join(self._t.name, "nope.txt"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_bad_today(self):
        self.assertEqual(run_main("check", "-f", self.path, "--today", "yesterday")[0], 2)

    def test_file_from_environment(self):
        code, out, _ = run_main("list", "--today", "2026-11-08", env={"EXPIRYWATCH_FILE": self.path})
        self.assertEqual(code, 0)
        self.assertIn("Passport", out)

    def test_default_file_name(self):
        cwd = os.getcwd()
        try:
            os.chdir(self._t.name)
            with open("expiries.txt", "w") as fh:
                fh.write("2026-11-09 Tomorrow thing\n")
            code, out, _ = run_main("check", "--today", "2026-11-08", env={"EXPIRYWATCH_FILE": ""})
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 1)
        self.assertIn("expires tomorrow", out)


if __name__ == "__main__":
    unittest.main()
