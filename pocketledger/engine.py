"""Balances, price lookup and currency conversion."""

from __future__ import annotations

import bisect
import datetime as dt
from collections import deque
from decimal import Decimal
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .model import Ledger, Posting, Price, Transaction

ZERO = Decimal(0)


class Inventory(dict):
    """Mapping currency -> Decimal with a few helpers."""

    def add(self, currency: str, number: Decimal) -> None:
        self[currency] = self.get(currency, ZERO) + number

    def merge(self, other: "Inventory", sign: int = 1) -> None:
        for cur, n in other.items():
            self.add(cur, n * sign)

    def nonzero(self) -> "Inventory":
        return Inventory({c: n for c, n in self.items() if n != 0})

    def copy(self) -> "Inventory":  # type: ignore[override]
        return Inventory(self)


class PriceBook:
    """Historical exchange rates; never looks into the future of ``on``."""

    def __init__(self, prices: Iterable[Price] = ()):
        self._edges: Dict[Tuple[str, str], List[Tuple[dt.date, Decimal]]] = {}
        self._adj: Dict[str, Set[str]] = {}
        for p in sorted(prices, key=lambda p: p.date):
            self.add(p)

    def add(self, p: Price) -> None:
        self._edges.setdefault((p.base, p.quote), []).append((p.date, p.rate))
        self._adj.setdefault(p.base, set()).add(p.quote)
        self._adj.setdefault(p.quote, set()).add(p.base)

    def _direct(self, base: str, quote: str, on: dt.date) -> Optional[Decimal]:
        series = self._edges.get((base, quote))
        if series:
            idx = bisect.bisect_right([d for d, _ in series], on)
            if idx:
                return series[idx - 1][1]
        series = self._edges.get((quote, base))
        if series:
            idx = bisect.bisect_right([d for d, _ in series], on)
            if idx:
                return Decimal(1) / series[idx - 1][1]
        return None

    def rate(self, base: str, quote: str, on: dt.date) -> Optional[Decimal]:
        """How many ``quote`` one ``base`` is worth on ``on`` (None if unknown)."""
        if base == quote:
            return Decimal(1)
        direct = self._direct(base, quote, on)
        if direct is not None:
            return direct
        seen = {base}
        queue = deque([(base, Decimal(1))])
        while queue:
            cur, acc = queue.popleft()
            for nxt in sorted(self._adj.get(cur, ())):
                if nxt in seen:
                    continue
                r = self._direct(cur, nxt, on)
                if r is None:
                    continue
                if nxt == quote:
                    return acc * r
                seen.add(nxt)
                queue.append((nxt, acc * r))
        return None

    def convert(self, number: Decimal, base: str, quote: str, on: dt.date) -> Optional[Decimal]:
        r = self.rate(base, quote, on)
        return None if r is None else number * r


def iter_postings(ledger: Ledger) -> Iterator[Tuple[Transaction, Posting]]:
    """All postings (elided amounts filled in) in date order."""
    for txn in ledger.sorted_transactions():
        for p in txn.resolved():
            if p.number is not None:
                yield txn, p


def balances(ledger: Ledger, as_of: Optional[dt.date] = None, start: Optional[dt.date] = None,
             before: Optional[dt.date] = None) -> Dict[str, Inventory]:
    """Per-account inventories for postings with ``start <= date <= as_of``.

    ``before`` (exclusive upper bound) takes precedence over ``as_of``.
    """
    out: Dict[str, Inventory] = {}
    for txn, p in iter_postings(ledger):
        if start is not None and txn.date < start:
            continue
        if before is not None:
            if txn.date >= before:
                continue
        elif as_of is not None and txn.date > as_of:
            continue
        out.setdefault(p.account, Inventory()).add(p.currency, p.number)  # type: ignore[arg-type]
    return out


def under(account: str, prefix: str) -> bool:
    return account == prefix or account.startswith(prefix + ":")


def sum_prefix(bals: Dict[str, Inventory], prefix: str) -> Inventory:
    total = Inventory()
    for acct, inv in bals.items():
        if under(acct, prefix):
            total.merge(inv)
    return total


def to_currency(inv: Inventory, target: str, prices: PriceBook, on: dt.date) -> Tuple[Decimal, List[str]]:
    """Convert an inventory to ``target``; also return currencies with no rate."""
    total, missing = ZERO, []
    for cur, n in inv.items():
        if n == 0:
            continue
        v = prices.convert(n, cur, target, on)
        if v is None:
            missing.append(cur)
        else:
            total += v
    return total, sorted(set(missing))


def add_months(d: dt.date, months: int) -> dt.date:
    y, m = divmod(d.year * 12 + d.month - 1 + months, 12)
    y, m = y, m + 1
    last = [31, 29 if (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)) else 28, 31, 30, 31, 30,
            31, 31, 30, 31, 30, 31][m - 1]
    return dt.date(y, m, min(d.day, last))


def month_start(d: dt.date) -> dt.date:
    return d.replace(day=1)


def month_end(d: dt.date) -> dt.date:
    return add_months(d.replace(day=1), 1) - dt.timedelta(days=1)


def months_between(start: dt.date, end: dt.date) -> List[dt.date]:
    """First-of-month dates covering ``start``..``end`` inclusive."""
    cur, out = month_start(start), []
    while cur <= end:
        out.append(cur)
        cur = add_months(cur, 1)
    return out
