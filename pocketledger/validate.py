"""Ledger validation: the checks that make the numbers trustworthy."""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from decimal import Decimal
from typing import Dict, List, Optional

from .engine import balances
from .model import Issue, Ledger, LedgerError
from .money import fmt_money, normalize_text, tolerance


def validate(ledger: Ledger, today: Optional[dt.date] = None) -> List[Issue]:
    """Return parse issues plus semantic ones. Errors mean "do not trust totals"."""
    issues: List[Issue] = list(ledger.issues)
    strict = bool(ledger.opens)

    for txn in ledger.transactions:
        try:
            txn.resolved()
        except LedgerError as e:
            issues.append(Issue("error", "elided", str(e), txn.file, txn.line))
            continue
        bad = txn.imbalance()
        if bad:
            detail = ", ".join(fmt_money(v, c) for c, v in sorted(bad.items()))
            issues.append(Issue("error", "unbalanced", "transaction does not balance (off by %s)" % detail,
                                txn.file, txn.line))
        if not any(p.number is not None for p in txn.postings):
            issues.append(Issue("error", "no-amounts", "no posting has an amount", txn.file, txn.line))
        for p in txn.postings:
            if strict and p.account not in ledger.opens:
                issues.append(Issue("error", "unopened", "account %s is used but never opened" % p.account,
                                    txn.file, p.line or txn.line))
            elif p.account in ledger.opens and txn.date < ledger.opens[p.account].date:
                issues.append(Issue("error", "before-open", "%s used on %s before it opened on %s" % (
                    p.account, txn.date, ledger.opens[p.account].date), txn.file, p.line or txn.line))
            closed = ledger.closes.get(p.account)
            if closed is not None and txn.date > closed:
                issues.append(Issue("error", "after-close", "%s used after it closed on %s" % (p.account, closed),
                                    txn.file, p.line or txn.line))
            allowed = ledger.opens[p.account].currencies if p.account in ledger.opens else ()
            if allowed and p.currency and p.currency not in allowed:
                issues.append(Issue("warning", "currency", "%s does not hold %s (allowed: %s)" % (
                    p.account, p.currency, ",".join(allowed)), txn.file, p.line or txn.line))
        if today is not None and txn.date > today:
            issues.append(Issue("warning", "future", "transaction is dated in the future (%s)" % txn.date,
                                txn.file, txn.line))

    for a in ledger.assertions:
        if strict and a.account not in ledger.opens:
            issues.append(Issue("error", "unopened", "balance assertion on unopened account %s" % a.account,
                                a.file, a.line))
            continue
        bals = balances(ledger, before=a.date)
        have = sum((inv.get(a.currency, Decimal(0)) for acct, inv in bals.items()
                    if acct == a.account or acct.startswith(a.account + ":")), Decimal(0))
        if abs(have - a.number) > tolerance(a.currency):
            issues.append(Issue("error", "balance", "%s on %s: ledger says %s, assertion says %s (difference %s)" % (
                a.account, a.date, fmt_money(have, a.currency), fmt_money(a.number, a.currency),
                fmt_money(have - a.number, a.currency)), a.file, a.line))

    seen: Dict[tuple, int] = defaultdict(int)
    for txn in ledger.transactions:
        try:
            resolved = txn.resolved() if not txn.imbalance() else []
        except LedgerError:
            resolved = []
        key = (txn.date, normalize_text(txn.label),
               tuple(sorted((p.account, str(p.number), p.currency) for p in resolved)))
        seen[key] += 1
        if seen[key] == 2 and resolved:
            issues.append(Issue("info", "duplicate", "identical transaction appears more than once "
                                "(%s %s); fine if intended" % (txn.date, txn.label), txn.file, txn.line))

    order = {"error": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda i: (order[i.severity], i.file, i.line))
    return issues
