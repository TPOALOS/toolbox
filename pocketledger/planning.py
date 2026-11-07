"""Loan and long-term planning calculators.

Loans use exact Decimal arithmetic rounded to the currency's minor unit each
period, the way lenders do. The growth and financial-independence projections
are straight-line models with fixed assumptions: use them to compare
scenarios, not to predict the future.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from decimal import Decimal
from typing import List, Optional

from .engine import add_months
from .money import quantize

MAX_MONTHS = 1200


@dataclass
class Payment:
    number: int
    date: Optional[dt.date]
    payment: Decimal
    interest: Decimal
    principal: Decimal
    balance: Decimal


@dataclass
class Schedule:
    rows: List[Payment]
    payment: Decimal
    total_interest: Decimal
    total_paid: Decimal

    @property
    def months(self) -> int:
        return len(self.rows)


def monthly_payment(principal: Decimal, annual_rate_pct: Decimal, months: int, currency: str = "") -> Decimal:
    if principal <= 0 or months <= 0:
        raise ValueError("principal and term must be positive")
    if annual_rate_pct < 0:
        raise ValueError("rate cannot be negative")
    r = annual_rate_pct / Decimal(1200)
    if r == 0:
        return quantize(principal / months, currency)
    factor = (1 + r) ** months
    return quantize(principal * r * factor / (factor - 1), currency)


def schedule(principal: Decimal, annual_rate_pct: Decimal, months: int, extra: Decimal = Decimal(0),
             start: Optional[dt.date] = None, currency: str = "") -> Schedule:
    """Full amortisation table; ``extra`` is paid on top every month."""
    if months > MAX_MONTHS:
        raise ValueError("term longer than %d months" % MAX_MONTHS)
    if extra < 0:
        raise ValueError("extra payment cannot be negative")
    base = monthly_payment(principal, annual_rate_pct, months, currency)
    r = annual_rate_pct / Decimal(1200)
    balance = principal
    rows: List[Payment] = []
    n = 0
    while balance > 0 and n < MAX_MONTHS * 2:
        n += 1
        interest = quantize(balance * r, currency)
        pay = min(base + extra, balance + interest)
        if n == months:  # the final scheduled payment absorbs rounding drift
            pay = balance + interest
        if pay <= interest and r > 0 and n > months:
            raise ValueError("payment does not cover interest")
        principal_paid = pay - interest
        balance = balance - principal_paid
        date = add_months(start, n) if start else None
        rows.append(Payment(n, date, pay, interest, principal_paid, balance))
    total_interest = sum((p.interest for p in rows), Decimal(0))
    total_paid = sum((p.payment for p in rows), Decimal(0))
    return Schedule(rows, base, total_interest, total_paid)


def compare_extra(principal: Decimal, annual_rate_pct: Decimal, months: int, extra: Decimal,
                  currency: str = "") -> dict:
    base = schedule(principal, annual_rate_pct, months, Decimal(0), None, currency)
    fast = schedule(principal, annual_rate_pct, months, extra, None, currency)
    return {"base": base, "with_extra": fast,
            "interest_saved": base.total_interest - fast.total_interest,
            "months_saved": base.months - fast.months}


def affordable_principal(payment: Decimal, annual_rate_pct: Decimal, months: int, currency: str = "") -> Decimal:
    """Largest loan a given monthly payment can service."""
    if payment <= 0 or months <= 0:
        raise ValueError("payment and term must be positive")
    r = annual_rate_pct / Decimal(1200)
    if r == 0:
        return quantize(payment * months, currency)
    return quantize(payment * (1 - (1 + r) ** -months) / r, currency)


def growth(initial: float, monthly: float, annual_return_pct: float, years: int,
           inflation_pct: float = 0.0) -> List[dict]:
    """Year-by-year balance with monthly contributions and compounding."""
    if years <= 0 or years > 100:
        raise ValueError("years must be between 1 and 100")
    r = (1 + annual_return_pct / 100) ** (1 / 12) - 1
    balance, contributed = float(initial), float(initial)
    rows = []
    for year in range(1, years + 1):
        for _ in range(12):
            balance = balance * (1 + r) + monthly
            contributed += monthly
        deflator = (1 + inflation_pct / 100) ** year
        rows.append({"year": year, "balance": balance, "contributed": contributed,
                     "growth": balance - contributed, "real_balance": balance / deflator})
    return rows


def years_to_independence(current: float, annual_spending: float, annual_saving: float,
                          annual_return_pct: float, inflation_pct: float = 0.0,
                          withdrawal_rate_pct: float = 4.0, max_years: int = 80) -> dict:
    """Years until savings reach ``annual_spending / withdrawal_rate`` (all in today's money)."""
    if annual_spending <= 0:
        raise ValueError("annual spending must be positive")
    if withdrawal_rate_pct <= 0:
        raise ValueError("withdrawal rate must be positive")
    real = (1 + annual_return_pct / 100) / (1 + inflation_pct / 100) - 1
    target = annual_spending / (withdrawal_rate_pct / 100)
    balance, year = float(current), 0
    path = [(0, balance)]
    while balance < target and year < max_years:
        balance = balance * (1 + real) + annual_saving
        year += 1
        path.append((year, balance))
    reached = balance >= target
    return {"target": target, "years": year if reached else None, "real_return": real,
            "path": path, "reached": reached,
            "note": "Assumes constant real return, spending and saving. The withdrawal-rate rule is a "
                    "rule of thumb, not a guarantee."}
