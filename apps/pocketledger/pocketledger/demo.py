"""Synthetic example data (a fictional person) for trying the tools safely."""

from __future__ import annotations

import datetime as dt
import random
from decimal import Decimal
from typing import List

from .engine import add_months

RULES = """# pocketledger categorisation rules: first match wins
/migros|bim|a101|carrefour/            => Expenses:Groceries
/netflix|spotify|youtube premium/      => Expenses:Subscriptions
/gym|fitness/                          => Expenses:Health
/maas|salary/ amount>0                 => Income:Salary
/shell|opet|petrol/                    => Expenses:Transport
/restaurant|cafe|kebap|pizza/          => Expenses:Dining
/electric|elektrik|su fatura|dogalgaz/ => Expenses:Utilities
/rent|kira/                            => Expenses:Rent
"""


def _q(x: float) -> str:
    return "%.2f" % x


def make_ledger(end: dt.date = dt.date(2026, 10, 31), months: int = 18, seed: int = 7) -> str:
    rng = random.Random(seed)
    first = add_months(end.replace(day=1), -(months - 1))
    out: List[str] = ['option "reporting_currency" "TRY"', ""]
    for acct, cur in [("Assets:Bank:Checking", "TRY"), ("Assets:Bank:Savings", "TRY"), ("Assets:Cash", "TRY"),
                      ("Assets:Invest:USD", "USD"), ("Liabilities:CreditCard", "TRY"),
                      ("Liabilities:Loan", "TRY"), ("Equity:Opening", "TRY"),
                      ("Income:Salary", "TRY"), ("Income:Interest", "TRY")]:
        out.append("%s open %s %s" % (first.isoformat(), acct, cur))
    for acct in ["Groceries", "Subscriptions", "Health", "Transport", "Dining", "Utilities", "Rent", "Shopping",
                 "Travel", "Fees"]:
        out.append("%s open Expenses:%s TRY" % (first.isoformat(), acct))
    out += ["", "budget Expenses:Groceries 9000 TRY monthly", "budget Expenses:Dining 4000 TRY monthly",
            "budget Expenses:Transport 3500 TRY monthly", "budget Expenses:Shopping 3000 TRY monthly", ""]
    out += ["%s * \"Opening balances\"" % first.isoformat(),
            "  Assets:Bank:Checking   40000.00 TRY", "  Assets:Bank:Savings    120000.00 TRY",
            "  Liabilities:Loan       -180000.00 TRY", "  Equity:Opening", ""]
    usd_rate = 30.0
    out.append("%s price USD %s TRY" % (first.isoformat(), _q(usd_rate)))
    netflix = 149.99
    for i in range(months):
        m = add_months(first, i)
        d = lambda day: m.replace(day=min(day, 28)).isoformat()
        usd_rate += rng.uniform(0.2, 0.9)
        out.append("%s price USD %s TRY" % (d(15), _q(usd_rate)))
        out += ["%s * \"Acme Corp\" \"salary\"" % d(1), "  Assets:Bank:Checking   42000.00 TRY", "  Income:Salary", ""]
        out += ["%s * \"Landlord\" \"rent\"" % d(3), "  Expenses:Rent   14500.00 TRY", "  Assets:Bank:Checking", ""]
        out += ["%s * \"Loan payment\"" % d(5), "  Liabilities:Loan   4200.00 TRY", "  Assets:Bank:Checking", ""]
        if i == months - 3:
            netflix = 189.99
        for payee, amount in [("Netflix", netflix), ("Spotify", 59.99), ("Fitness Club", 899.00)]:
            out += ["%s * \"%s\"" % (d(8), payee), "  Expenses:Subscriptions   %s TRY" % _q(amount),
                    "  Liabilities:CreditCard", ""]
        for _ in range(rng.randint(6, 9)):
            day = rng.randint(1, 28)
            out += ["%s * \"%s\"" % (d(day), rng.choice(["Migros", "BIM", "A101", "Carrefour"])),
                    "  Expenses:Groceries   %s TRY" % _q(rng.uniform(250, 1100)), "  Liabilities:CreditCard", ""]
        for _ in range(rng.randint(3, 6)):
            out += ["%s * \"%s\"" % (d(rng.randint(1, 28)), rng.choice(["Kebap House", "Cafe Nero", "Pizza Place"])),
                    "  Expenses:Dining   %s TRY" % _q(rng.uniform(180, 700)), "  Liabilities:CreditCard", ""]
        for _ in range(rng.randint(2, 4)):
            out += ["%s * \"%s\"" % (d(rng.randint(1, 28)), rng.choice(["Shell", "Opet"])),
                    "  Expenses:Transport   %s TRY" % _q(rng.uniform(700, 1400)), "  Assets:Bank:Checking", ""]
        out += ["%s * \"Electric Company\" \"electricity\"" % d(12),
                "  Expenses:Utilities   %s TRY" % _q(rng.uniform(450, 1100)), "  Assets:Bank:Checking", ""]
        out += ["%s * \"Credit card payment\"" % d(25), "  Liabilities:CreditCard   %s TRY" % _q(8800 + rng.uniform(0, 600)),
                "  Assets:Bank:Checking", ""]
        out += ["%s * \"Transfer to savings\"" % d(26), "  Assets:Bank:Savings   5000.00 TRY", "  Assets:Bank:Checking", ""]
        out += ["%s * \"Bank\" \"interest\"" % d(28), "  Assets:Bank:Savings   %s TRY" % _q(rng.uniform(900, 1300)),
                "  Income:Interest", ""]
        if i % 4 == 2:
            out += ["%s * \"Buy dollars\"" % d(20), "  Assets:Invest:USD   100.00 USD @ %s TRY" % _q(usd_rate),
                    "  Assets:Bank:Checking", ""]
        if i % 3 == 1:
            out += ["%s * \"%s\"" % (d(rng.randint(1, 28)), rng.choice(["Zara", "Teknosa", "Decathlon"])),
                    "  Expenses:Shopping   %s TRY" % _q(rng.uniform(900, 3500)), "  Liabilities:CreditCard", ""]
    # a deliberately odd pair of entries for the anomaly detector
    odd = end.replace(day=10)
    out += ["%s * \"Teknosa\" \"laptop bag\"" % odd.isoformat(), "  Expenses:Shopping   24990.00 TRY",
            "  Liabilities:CreditCard", ""]
    out += ["%s * \"Shell\"" % odd.isoformat(), "  Expenses:Transport   1111.00 TRY", "  Assets:Bank:Checking", ""]
    out += ["%s * \"Shell\"" % (odd + dt.timedelta(days=1)).isoformat(), "  Expenses:Transport   1111.00 TRY",
            "  Assets:Bank:Checking", ""]
    return "\n".join(out) + "\n"


def make_statement(end: dt.date = dt.date(2026, 10, 31), seed: int = 11) -> str:
    """A fictional Turkish-style bank CSV (semicolons, dd.mm.yyyy, 1.234,56)."""
    rng = random.Random(seed)
    rows = []
    balance = Decimal("12000.00")
    start = end - dt.timedelta(days=45)
    day = start
    entries = []
    while day <= end:
        if day.day == 1:
            entries.append((day, "ACME CORP MAAS ODEMESI", Decimal("42000.00")))
        if day.day == 3:
            entries.append((day, "KIRA ODEMESI HAVALE", Decimal("-14500.00")))
        if day.day == 8:
            entries.append((day, "NETFLIX.COM 800123", Decimal("-189.99")))
        if rng.random() < 0.5:
            name = rng.choice(["MIGROS ANKARA 4421", "BIM A.S. 1182", "SHELL ISTANBUL", "CAFE NERO 22", "GARANTI ATM"])
            entries.append((day, name, -Decimal(rng.randint(80, 1200)) - Decimal("0.50")))
        day += dt.timedelta(days=1)
    for d, desc, amt in entries:
        balance += amt
        sign = "%s" % format(amt, ",.2f").replace(",", "X").replace(".", ",").replace("X", ".")
        bal = format(balance, ",.2f").replace(",", "X").replace(".", ",").replace("X", ".")
        rows.append("%s;%s;%s;%s" % (d.strftime("%d.%m.%Y"), desc, sign, bal))
    return "Tarih;Açıklama;Tutar;Bakiye\n" + "\n".join(rows) + "\n"
