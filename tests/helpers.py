"""Shared fixtures for the tests (all data is synthetic)."""

import datetime as dt
import io
import os
import tempfile
from contextlib import redirect_stderr, redirect_stdout

from pocketledger.cli import main
from pocketledger.parser import parse_text

SMALL = '''option "reporting_currency" "TRY"
2026-01-01 open Assets:Bank TRY
2026-01-01 open Assets:Usd USD
2026-01-01 open Liabilities:Card TRY
2026-01-01 open Equity:Opening TRY
2026-01-01 open Income:Salary TRY
2026-01-01 open Expenses:Food TRY
2026-01-01 open Expenses:Rent TRY
2026-01-01 price USD 30 TRY
2026-02-01 price USD 33 TRY

2026-01-01 * "Opening"
  Assets:Bank   1000.00 TRY
  Equity:Opening

2026-01-02 * "Employer" "salary"
  Assets:Bank   5000.00 TRY
  Income:Salary

2026-01-05 * "Migros" "shopping" #food
  Expenses:Food   200.00 TRY
  Liabilities:Card

2026-01-10 * "Landlord"
  Expenses:Rent   1500.00 TRY
  Assets:Bank

2026-01-15 * "Buy USD"
  Assets:Usd   100.00 USD @ 30 TRY
  Assets:Bank
'''

TODAY = dt.date(2026, 1, 31)


def small_ledger():
    return parse_text(SMALL)


def run_cli(*argv):
    """Run the CLI in-process; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:  # argparse errors
            code = e.code if isinstance(e.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class TempDir:
    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory()
        return self._tmp.name

    def __exit__(self, *exc):
        self._tmp.cleanup()


def write(path, text, mode="w", encoding="utf-8"):
    if "b" in mode:
        with open(path, mode) as fh:
            fh.write(text)
    else:
        with open(path, mode, encoding=encoding) as fh:
            fh.write(text)
    return path


def slurp(path, encoding="utf-8"):
    with open(path, encoding=encoding) as fh:
        return fh.read()
