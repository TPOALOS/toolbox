"""Data model: transactions, postings, and the ledger that holds them."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Dict, List, Optional, Tuple

from .money import tolerance

ACCOUNT_TYPES = ("Assets", "Liabilities", "Equity", "Income", "Expenses")


class LedgerError(Exception):
    """A ledger problem that makes a calculation impossible."""


def valid_account(name: str) -> bool:
    parts = name.split(":")
    if len(parts) < 2 or parts[0] not in ACCOUNT_TYPES:
        return False
    for part in parts[1:]:
        if not part or not (part[0].isupper() or part[0].isdigit()):
            return False
        if not all(c.isalnum() or c in "-_" for c in part):
            return False
    return True


def account_type(name: str) -> str:
    return name.split(":", 1)[0]


@dataclass
class Posting:
    account: str
    number: Optional[Decimal] = None
    currency: Optional[str] = None
    price: Optional[Tuple[Decimal, str]] = None
    meta: Dict[str, str] = field(default_factory=dict)
    line: int = 0

    @property
    def weight(self) -> Optional[Tuple[Decimal, str]]:
        """Amount used for balancing: units times price when a price is given."""
        if self.number is None or self.currency is None:
            return None
        if self.price is not None:
            return self.number * self.price[0], self.price[1]
        return self.number, self.currency


@dataclass
class Transaction:
    date: dt.date
    flag: str = "*"
    payee: str = ""
    narration: str = ""
    postings: List[Posting] = field(default_factory=list)
    tags: Tuple[str, ...] = ()
    links: Tuple[str, ...] = ()
    meta: Dict[str, str] = field(default_factory=dict)
    file: str = ""
    line: int = 0

    @property
    def label(self) -> str:
        return self.payee or self.narration

    def residual(self) -> Dict[str, Decimal]:
        total: Dict[str, Decimal] = {}
        for p in self.postings:
            w = p.weight
            if w is not None:
                total[w[1]] = total.get(w[1], Decimal(0)) + w[0]
        return total

    def resolved(self) -> List[Posting]:
        """Postings with the single elided amount (if any) filled in."""
        elided = [p for p in self.postings if p.number is None]
        if len(elided) > 1:
            raise LedgerError("%s:%d: more than one posting without an amount" % (self.file, self.line))
        if not elided:
            return list(self.postings)
        res = self.residual()
        out: List[Posting] = []
        for p in self.postings:
            if p.number is not None:
                out.append(p)
                continue
            for cur, amount in sorted(res.items()):
                if amount != 0:
                    out.append(Posting(p.account, -amount, cur, None, dict(p.meta), p.line))
        return out

    def imbalance(self) -> Dict[str, Decimal]:
        """Per-currency residual beyond rounding tolerance (empty = balanced)."""
        if any(p.number is None for p in self.postings):
            return {}  # the elided posting absorbs whatever is left
        slack = 1 + sum(1 for p in self.postings if p.price is not None)
        bad = {}
        for cur, amount in self.residual().items():
            if abs(amount) > tolerance(cur) * slack:
                bad[cur] = amount
        return bad


@dataclass
class Open:
    date: dt.date
    account: str
    currencies: Tuple[str, ...] = ()


@dataclass
class Price:
    date: dt.date
    base: str
    rate: Decimal
    quote: str


@dataclass
class BalanceAssertion:
    date: dt.date
    account: str
    number: Decimal
    currency: str
    file: str = ""
    line: int = 0


@dataclass
class Budget:
    account: str
    number: Decimal
    currency: str
    period: str = "monthly"

    PERIOD_MONTHS = {"weekly": Decimal(12) / Decimal(52), "monthly": Decimal(1),
                     "quarterly": Decimal(3), "yearly": Decimal(12)}

    def monthly(self) -> Decimal:
        """Budget scaled to a monthly amount."""
        return self.number / self.PERIOD_MONTHS[self.period]


@dataclass
class Issue:
    severity: str  # "error" | "warning" | "info"
    code: str
    message: str
    file: str = ""
    line: int = 0

    def __str__(self) -> str:
        where = "%s:%d: " % (self.file, self.line) if self.file else ""
        return "%s%s [%s] %s" % (where, self.severity, self.code, self.message)


@dataclass
class Ledger:
    transactions: List[Transaction] = field(default_factory=list)
    opens: Dict[str, Open] = field(default_factory=dict)
    closes: Dict[str, dt.date] = field(default_factory=dict)
    prices: List[Price] = field(default_factory=list)
    assertions: List[BalanceAssertion] = field(default_factory=list)
    budgets: List[Budget] = field(default_factory=list)
    options: Dict[str, str] = field(default_factory=dict)
    issues: List[Issue] = field(default_factory=list)

    def sorted_transactions(self) -> List[Transaction]:
        return sorted(self.transactions, key=lambda t: t.date)

    def accounts(self) -> List[str]:
        seen = set(self.opens)
        for t in self.transactions:
            for p in t.postings:
                seen.add(p.account)
        return sorted(seen)

    def currencies(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for t in self.transactions:
            for p in t.postings:
                if p.currency:
                    counts[p.currency] = counts.get(p.currency, 0) + 1
        return counts

    def reporting_currency(self, override: Optional[str] = None) -> str:
        if override:
            return override.upper()
        if self.options.get("reporting_currency"):
            return self.options["reporting_currency"].upper()
        counts = self.currencies()
        if not counts:
            return "USD"
        return max(sorted(counts), key=lambda c: counts[c])

    @property
    def errors(self) -> List[Issue]:
        return [i for i in self.issues if i.severity == "error"]
