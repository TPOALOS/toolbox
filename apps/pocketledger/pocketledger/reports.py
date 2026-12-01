"""Analyses over a ledger: cashflow, net worth, budgets, recurring charges, anomalies.

Every figure is returned as plain data so the CLI, JSON output and the HTML
report all show the same numbers. Conversions use the exchange rate in force on
the transaction date (never a later one); amounts that cannot be converted are
left out and their currencies are listed in ``Analyzer.missing``.
"""

from __future__ import annotations

import datetime as dt
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .engine import (Inventory, PriceBook, ZERO, add_months, balances, iter_postings, month_end,
                     month_start, months_between, sum_prefix, under)
from .model import Ledger
from .rules import merchant_key

LIQUID_DEFAULT = ("Assets:Bank", "Assets:Cash")

PERIODS = (("weekly", 7.0, 2.0), ("biweekly", 14.0, 2.0), ("monthly", 30.44, 4.0),
           ("quarterly", 91.3, 7.0), ("yearly", 365.25, 12.0))


@dataclass
class Recurring:
    label: str
    account: str
    period: str
    kind: str  # "fixed" subscription-like, or "variable" bill-like
    typical: Decimal
    last_amount: Decimal
    last_date: dt.date
    next_date: dt.date
    occurrences: int
    annual_cost: Decimal
    status: str  # "active" | "lapsed"
    price_change: Optional[Tuple[Decimal, Decimal, dt.date]] = None  # (old, new, first charged on)


@dataclass
class Finding:
    kind: str
    date: dt.date
    label: str
    account: str
    amount: Decimal
    detail: str


def _pct(a: Decimal, b: Decimal) -> Optional[Decimal]:
    return None if b == 0 else a / b


class Analyzer:
    def __init__(self, ledger: Ledger, currency: Optional[str] = None, today: Optional[dt.date] = None):
        self.ledger = ledger
        self.prices = PriceBook(ledger.prices)
        self.currency = ledger.reporting_currency(currency)
        self.today = today or dt.date.today()
        self.missing: set = set()

    # ------------------------------------------------------------- basics
    def conv(self, number: Decimal, currency: str, on: dt.date) -> Decimal:
        value = self.prices.convert(number, currency, self.currency, on)
        if value is None:
            self.missing.add(currency)
            return ZERO
        return value

    def inv_value(self, inv: Inventory, on: dt.date) -> Decimal:
        return sum((self.conv(n, c, on) for c, n in inv.items() if n != 0), ZERO)

    def flows(self, start: dt.date, end: dt.date) -> Tuple[Dict[str, Decimal], Dict[str, Decimal]]:
        """(income by account, expenses by account) as positive numbers."""
        income: Dict[str, Decimal] = defaultdict(Decimal)
        expenses: Dict[str, Decimal] = defaultdict(Decimal)
        for txn, p in iter_postings(self.ledger):
            if txn.date < start or txn.date > end:
                continue
            root = p.account.split(":", 1)[0]
            if root == "Income":
                income[p.account] += -self.conv(p.number, p.currency, txn.date)
            elif root == "Expenses":
                expenses[p.account] += self.conv(p.number, p.currency, txn.date)
        return dict(income), dict(expenses)

    # --------------------------------------------------------- statements
    def income_statement(self, start: dt.date, end: dt.date) -> dict:
        income, expenses = self.flows(start, end)
        ti, te = sum(income.values(), ZERO), sum(expenses.values(), ZERO)
        return {
            "start": start, "end": end, "currency": self.currency,
            "income": sorted(income.items(), key=lambda kv: -kv[1]),
            "expenses": sorted(expenses.items(), key=lambda kv: -kv[1]),
            "total_income": ti, "total_expenses": te, "net": ti - te,
            "savings_rate": _pct(ti - te, ti),
        }

    def monthly_cashflow(self, start: dt.date, end: dt.date) -> List[dict]:
        rows = {m: [ZERO, ZERO] for m in months_between(start, end)}
        for txn, p in iter_postings(self.ledger):
            m = month_start(txn.date)
            if m not in rows:
                continue
            root = p.account.split(":", 1)[0]
            if root == "Income":
                rows[m][0] += -self.conv(p.number, p.currency, txn.date)
            elif root == "Expenses":
                rows[m][1] += self.conv(p.number, p.currency, txn.date)
        out = []
        for m in sorted(rows):
            inc, exp = rows[m]
            out.append({"month": m, "income": inc, "expenses": exp, "net": inc - exp,
                        "savings_rate": _pct(inc - exp, inc)})
        return out

    def balance_sheet(self, as_of: Optional[dt.date] = None) -> dict:
        as_of = as_of or self.today
        bals = balances(self.ledger, as_of=as_of)
        rows = {"Assets": [], "Liabilities": []}
        for acct in sorted(bals):
            root = acct.split(":", 1)[0]
            if root in rows and bals[acct].nonzero():
                rows[root].append((acct, bals[acct].nonzero(), self.inv_value(bals[acct], as_of)))
        assets = sum((v for _, _, v in rows["Assets"]), ZERO)
        liab = sum((v for _, _, v in rows["Liabilities"]), ZERO)
        return {"as_of": as_of, "currency": self.currency, "assets": rows["Assets"],
                "liabilities": rows["Liabilities"], "total_assets": assets,
                "total_liabilities": -liab, "net_worth": assets + liab}

    def net_worth_series(self, start: dt.date, end: dt.date) -> List[Tuple[dt.date, Decimal, Decimal, Decimal]]:
        """(date, assets, liabilities, net worth) at each month end up to ``end``."""
        postings = [(t.date, p.account.split(":", 1)[0], p.currency, p.number)
                    for t, p in iter_postings(self.ledger)
                    if p.account.split(":", 1)[0] in ("Assets", "Liabilities")]
        holdings = {"Assets": Inventory(), "Liabilities": Inventory()}
        idx, out = 0, []
        for m in months_between(start, end):
            snap = min(month_end(m), end)
            while idx < len(postings) and postings[idx][0] <= snap:
                _, root, cur, num = postings[idx]
                holdings[root].add(cur, num)
                idx += 1
            a = self.inv_value(holdings["Assets"], snap)
            l = self.inv_value(holdings["Liabilities"], snap)
            out.append((snap, a, -l, a + l))
        return out

    # ------------------------------------------------------------ budgets
    def budgets(self, month: Optional[dt.date] = None) -> dict:
        month = month_start(month or self.today)
        end = month_end(month)
        income, expenses = self.flows(month, end)
        current = month == month_start(self.today)
        days = end.day
        fraction = Decimal(min(self.today.day, days)) / Decimal(days) if current else Decimal(1)
        rows = []
        covered = set()
        for b in self.ledger.budgets:
            actual = sum((v for a, v in expenses.items() if under(a, b.account)), ZERO)
            covered.update(a for a in expenses if under(a, b.account))
            limit = self.conv(b.monthly(), b.currency, min(end, self.today) if current else end)
            projected = actual / fraction if current and fraction >= Decimal("0.15") else None
            if actual > limit:
                status = "over"
            elif projected is not None and projected > limit:
                status = "on pace to exceed"
            else:
                status = "ok"
            rows.append({"account": b.account, "period": b.period, "budget": limit, "actual": actual,
                         "remaining": limit - actual, "used": _pct(actual, limit),
                         "projected": projected, "status": status})
        rows.sort(key=lambda r: -(r["used"] or ZERO))
        unbudgeted = sorted(((a, v) for a, v in expenses.items() if a not in covered and v != 0),
                            key=lambda kv: -kv[1])
        return {"month": month, "currency": self.currency, "rows": rows, "unbudgeted": unbudgeted,
                "partial": current, "fraction": fraction}

    # ---------------------------------------------------------- recurring
    def _expense_events(self) -> Dict[Tuple[str, str], List[Tuple[dt.date, Decimal, str]]]:
        groups: Dict[Tuple[str, str], List[Tuple[dt.date, Decimal, str]]] = defaultdict(list)
        for txn, p in iter_postings(self.ledger):
            if p.account.split(":", 1)[0] != "Expenses" or txn.date > self.today:
                continue
            key = merchant_key(txn.label, 3)
            if not key:
                continue
            amount = self.conv(p.number, p.currency, txn.date)
            if amount > 0:
                groups[(key, p.account)].append((txn.date, amount, txn.label))
        return groups

    def recurring(self, min_occurrences: int = 3) -> List[Recurring]:
        out: List[Recurring] = []
        for (key, account), events in self._expense_events().items():
            events.sort()
            # collapse same-day duplicates of identical amount into one event
            dates = [e[0] for e in events]
            if len(events) < 2:
                continue
            gaps = [(b - a).days for a, b in zip(dates, dates[1:]) if (b - a).days > 0]
            if not gaps:
                continue
            median_gap = statistics.median(gaps)
            period = None
            for name, days, tol in PERIODS:
                if abs(median_gap - days) <= tol:
                    period, pdays, ptol = name, days, tol
                    break
            if period is None:
                continue
            need = 2 if period == "yearly" else min_occurrences
            if len(events) < need:
                continue
            regular = sum(1 for g in gaps if abs(g - pdays) <= ptol + 2) / len(gaps)
            if regular < 0.7:
                continue
            amounts = [e[1] for e in events]
            typical = Decimal(str(statistics.median(amounts)))
            stable = sum(1 for a in amounts if abs(a - typical) <= typical * Decimal("0.10")) / len(amounts)
            distinct = len({a.quantize(Decimal("0.01")) for a in amounts})
            kind = "fixed" if stable >= 0.7 or distinct <= max(2, len(amounts) // 4) else "variable"
            last_date, last_amount = events[-1][0], events[-1][1]
            if period == "weekly":
                nxt = last_date + dt.timedelta(days=7)
            elif period == "biweekly":
                nxt = last_date + dt.timedelta(days=14)
            else:
                nxt = add_months(last_date, {"monthly": 1, "quarterly": 3, "yearly": 12}[period])
            status = "active" if (self.today - last_date).days <= pdays * 1.6 + 5 else "lapsed"
            change = None
            if kind == "fixed" and len(amounts) >= 3:
                k = len(events) - 1
                while k >= 0 and abs(amounts[k] - last_amount) <= last_amount * Decimal("0.02"):
                    k -= 1
                if k >= 0:  # amounts[k] is the last charge at the previous price
                    changed_on = events[k + 1][0]
                    if (self.today - changed_on).days <= 120:
                        change = (amounts[k], last_amount, changed_on)
            annual = typical * Decimal(str(365.25 / pdays))
            label = events[-1][2]
            out.append(Recurring(label, account, period, kind, typical, last_amount, last_date, nxt,
                                 len(events), annual, status, change))
        out.sort(key=lambda r: (r.status != "active", -r.annual_cost, r.label))
        return out

    # ---------------------------------------------------------- anomalies
    def anomalies(self, lookback_days: int = 180) -> List[Finding]:
        since = self.today - dt.timedelta(days=lookback_days)
        recurring = self.recurring()
        regular = {merchant_key(r.label, 3) for r in recurring if r.kind == "fixed"}
        by_cat: Dict[str, List[Tuple[dt.date, Decimal, str]]] = defaultdict(list)
        for txn, p in iter_postings(self.ledger):
            if p.account.split(":", 1)[0] != "Expenses" or txn.date > self.today:
                continue
            amount = self.conv(p.number, p.currency, txn.date)
            if amount > 0:
                cat = ":".join(p.account.split(":")[:2])
                by_cat[cat].append((txn.date, amount, txn.label))
        findings: List[Finding] = []
        for cat, items in by_cat.items():
            for i, (d, amount, label) in enumerate(items):
                if d < since or merchant_key(label, 3) in regular:
                    continue
                history = [a for j, (hd, a, _) in enumerate(items) if j != i and hd <= d]
                if len(history) < 6:
                    continue
                med = statistics.median(history)
                mad = statistics.median(abs(a - med) for a in history)
                if mad == 0:
                    unusual = amount > med * 3
                    score = None
                else:
                    score = Decimal("0.6745") * (amount - med) / mad
                    unusual = score > Decimal("3.5") and amount > med * Decimal("1.5")
                if unusual:
                    seen_before = any(lab and merchant_key(lab, 3) == merchant_key(label, 3)
                                      for hd, _, lab in items if hd < d)
                    kind = "outlier" if seen_before else "new-large"
                    detail = "%.1fx the usual %s spend (median %.2f)" % (
                        float(amount / med) if med else 0.0, cat.split(":")[1], float(med))
                    if kind == "new-large":
                        detail = "first time at this merchant, " + detail
                    findings.append(Finding(kind, d, label, cat, amount, detail))
        findings.extend(self._duplicates(since))
        for r in recurring:
            if r.price_change and r.status == "active":
                old, new, since_date = r.price_change
                findings.append(Finding("price-change", since_date, r.label, r.account, new,
                                        "recurring charge changed from %.2f to %.2f (%+.1f%%)" % (
                                            float(old), float(new), float((new - old) / old * 100))))
        findings.sort(key=lambda f: (f.date, f.label), reverse=True)
        return findings

    def _duplicates(self, since: dt.date) -> List[Finding]:
        groups: Dict[Tuple[str, str, Decimal], List[dt.date]] = defaultdict(list)
        counts: Dict[str, List[dt.date]] = defaultdict(list)
        for txn, p in iter_postings(self.ledger):
            if p.account.split(":", 1)[0] != "Expenses" or txn.date > self.today:
                continue
            amount = self.conv(p.number, p.currency, txn.date)
            if amount <= 0:
                continue
            key = merchant_key(txn.label, 3) or txn.label
            groups[(key, p.account, amount)].append(txn.date)
            counts[key].append(txn.date)
        out = []
        for (key, account, amount), dates in groups.items():
            dates.sort()
            all_dates = sorted(counts[key])
            if len(all_dates) >= 5:
                gaps = [(b - a).days for a, b in zip(all_dates, all_dates[1:])]
                if statistics.median(gaps) <= 4:
                    continue  # a merchant you visit constantly, repeats are normal
            for a, b in zip(dates, dates[1:]):
                if b >= since and (b - a).days <= 3:
                    out.append(Finding("duplicate", b, key, account, amount,
                                       "same amount at the same merchant %d day(s) after %s" % ((b - a).days, a)))
        return out

    # ------------------------------------------------------------- health
    def health(self, liquid: Sequence[str] = LIQUID_DEFAULT) -> dict:
        first_of_this = month_start(self.today)
        months = [add_months(first_of_this, -i) for i in (3, 2, 1)]
        data = {m["month"]: m for m in self.monthly_cashflow(months[0], add_months(first_of_this, -1))}
        used = [data[m] for m in months if m in data and (data[m]["income"] or data[m]["expenses"])]
        notes: List[str] = []
        if used:
            avg_inc = sum((m["income"] for m in used), ZERO) / len(used)
            avg_exp = sum((m["expenses"] for m in used), ZERO) / len(used)
        else:
            avg_inc = avg_exp = ZERO
            notes.append("no complete month of data yet; averages are zero")
        bals = balances(self.ledger, as_of=self.today)
        liquid_inv = Inventory()
        for pre in liquid:
            liquid_inv.merge(sum_prefix(bals, pre))
        if not liquid_inv.nonzero():
            liquid_inv = sum_prefix(bals, "Assets")
            notes.append("no %s accounts found; used all Assets as liquid" % "/".join(liquid))
        liquid_value = self.inv_value(liquid_inv, self.today)
        sheet = self.balance_sheet(self.today)
        savings_rate = _pct(avg_inc - avg_exp, avg_inc)
        months_cover = _pct(liquid_value, avg_exp)
        annual_income = avg_inc * 12
        dti = _pct(sheet["total_liabilities"], annual_income)
        if savings_rate is not None:
            sr = float(savings_rate)
            notes.append("savings rate %.0f%% (a common rule of thumb is 20%% or more)" % (sr * 100))
        if months_cover is not None:
            notes.append("liquid assets cover %.1f months of spending (common guideline: 3 to 6)" % float(months_cover))
        if dti is not None and sheet["total_liabilities"] > 0:
            notes.append("liabilities equal %.0f%% of annualised income" % (float(dti) * 100))
        return {"currency": self.currency, "months_used": len(used), "avg_income": avg_inc,
                "avg_expenses": avg_exp, "savings_rate": savings_rate, "liquid_assets": liquid_value,
                "months_of_cover": months_cover, "liabilities": sheet["total_liabilities"],
                "net_worth": sheet["net_worth"], "liabilities_to_income": dti, "notes": notes}

    def forecast(self, months: int = 6, liquid: Sequence[str] = LIQUID_DEFAULT) -> dict:
        h = self.health(liquid)
        net = h["avg_income"] - h["avg_expenses"]
        balance = h["liquid_assets"]
        rows = []
        first = add_months(month_start(self.today), 1)
        for i in range(months):
            balance += net
            rows.append((add_months(first, i), balance))
        return {"currency": self.currency, "monthly_net": net, "start": h["liquid_assets"], "rows": rows,
                "basis": "average of the last %d complete month(s); a straight-line extrapolation, not a prediction"
                         % h["months_used"]}

    # -------------------------------------------------------------- misc
    def top_payees(self, start: dt.date, end: dt.date, n: int = 10) -> List[Tuple[str, Decimal, int]]:
        totals: Dict[str, Decimal] = defaultdict(Decimal)
        counts: Dict[str, int] = defaultdict(int)
        names: Dict[str, str] = {}
        for txn, p in iter_postings(self.ledger):
            if p.account.split(":", 1)[0] != "Expenses" or not (start <= txn.date <= end):
                continue
            key = merchant_key(txn.label, 3) or txn.label
            names.setdefault(key, txn.label)
            totals[key] += self.conv(p.number, p.currency, txn.date)
            counts[key] += 1
        rows = [(names[k], totals[k], counts[k]) for k in totals]
        rows.sort(key=lambda r: -r[1])
        return rows[:n]


def account_tree(bals: Dict[str, Inventory], depth: int = 0, roots: Optional[Sequence[str]] = None):
    """Yield (indent, name, full_account, inventory) rows with parents aggregated."""
    agg: Dict[str, Inventory] = defaultdict(Inventory)
    for acct, inv in bals.items():
        parts = acct.split(":")
        for i in range(1, len(parts) + 1):
            agg[":".join(parts[:i])].merge(inv)
    for full in sorted(agg):
        parts = full.split(":")
        if roots and parts[0] not in roots:
            continue
        if depth and len(parts) > depth:
            continue
        inv = agg[full].nonzero()
        if inv:
            yield len(parts) - 1, parts[-1], full, inv
