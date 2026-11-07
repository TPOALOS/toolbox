"""Bank statement import: any CSV, auto-detected, deduplicated, categorised.

Nothing is written unless the caller asks; ``read_statement`` and
``build_transactions`` are pure. The same statement can be imported twice
without creating duplicates (stable ``import_id`` plus a same-day/same-amount
check against entries you typed by hand).
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from typing import Dict, List, Optional, Sequence, Tuple

from .model import BalanceAssertion, Ledger, Posting, Transaction
from .money import detect_decimal, normalize_text, parse_amount
from .rules import Rule, categorize

ENCODINGS = ("utf-8-sig", "cp1254", "cp1252", "latin-1")
DATE_FORMATS = ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%m/%d/%Y", "%d-%m-%Y", "%m-%d-%Y",
                "%Y/%m/%d", "%Y.%m.%d", "%d.%m.%y", "%d/%m/%y", "%m/%d/%y", "%Y%m%d",
                "%d %b %Y", "%d %B %Y", "%b %d, %Y", "%B %d, %Y", "%d-%b-%Y", "%d-%b-%y")
MAX_ROWS = 200_000

HEADER_WORDS = {
    "balance": ["balance", "bakiye", "saldo", "solde"],
    "debit": ["debit", "borc", "soll", "cargo", "withdrawal", "paid out", "money out", "cikis", "gider"],
    "credit": ["credit", "alacak", "haben", "abono", "deposit", "paid in", "money in", "giris", "gelir"],
    "amount": ["amount", "tutar", "betrag", "importe", "montant", "miktar", "islem tutari"],
    "date": ["date", "tarih", "datum", "fecha", "buchungstag", "booking", "posted", "valuta"],
    "description": ["description", "aciklama", "memo", "details", "detail", "narrative", "payee",
                    "beschreibung", "verwendungszweck", "buchungstext", "concepto", "libelle",
                    "merchant", "particulars"],
}


class StatementError(Exception):
    """The statement could not be understood (message explains why)."""


@dataclass
class Profile:
    delimiter: str = ","
    header_row: Optional[int] = 0
    date: Optional[int] = None
    description: List[int] = field(default_factory=list)
    amount: Optional[int] = None
    debit: Optional[int] = None
    credit: Optional[int] = None
    balance: Optional[int] = None
    date_format: str = "%Y-%m-%d"
    decimal: Optional[str] = None
    invert: bool = False
    currency: str = ""
    encoding: str = ""
    ambiguous_dates: bool = False

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Profile":
        data = json.loads(text)
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        prof = cls(**known)
        if not isinstance(prof.description, list):
            prof.description = [prof.description]
        return prof


@dataclass
class StatementRow:
    date: dt.date
    description: str
    amount: Decimal
    balance: Optional[Decimal]
    line: int
    import_id: str = ""


@dataclass
class ImportResult:
    transactions: List[Transaction] = field(default_factory=list)
    duplicates: List[Tuple[StatementRow, str]] = field(default_factory=list)
    skipped: List[Tuple[int, str]] = field(default_factory=list)
    assertion: Optional[BalanceAssertion] = None
    uncategorized: int = 0


# -------------------------------------------------------------- detection

def decode_bytes(data: bytes, encoding: str = "") -> Tuple[str, str]:
    if encoding:
        try:
            return data.decode(encoding), encoding
        except (UnicodeDecodeError, LookupError) as e:
            raise StatementError("cannot decode file as %s: %s" % (encoding, e))
    for enc in ENCODINGS:
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise StatementError("cannot decode file")


def sniff_delimiter(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()][:40]
    best, best_score = ",", (-1.0, -1)
    for cand in (",", ";", "\t", "|"):
        lengths = [len(r) for r in csv.reader(lines, delimiter=cand)]
        if not lengths:
            continue
        common, count = Counter(lengths).most_common(1)[0]
        if common < 2:
            continue
        score = (count / len(lengths), common)
        if score > best_score:
            best, best_score = cand, score
    return best


def _norm_header(cell: str) -> str:
    return normalize_text(cell).strip(" .:*")


def _classify_header(cell: str) -> Optional[str]:
    h = _norm_header(cell)
    if not h:
        return None
    for kind in ("balance", "debit", "credit", "amount", "date", "description"):
        words = HEADER_WORDS[kind]
        if h in words:
            return kind
    for kind in ("balance", "debit", "credit", "amount", "date", "description"):
        if any(w in h for w in HEADER_WORDS[kind]):
            return kind
    return None


def _try_date(text: str, fmt: str) -> Optional[dt.date]:
    text = text.strip()
    if not text:
        return None
    for candidate in (text, re.split(r"[ T]", text, maxsplit=1)[0]):
        try:
            return dt.datetime.strptime(candidate, fmt).date()
        except ValueError:
            continue
    return None


def detect_date_format(samples: Sequence[str]) -> Tuple[Optional[str], bool]:
    """Pick the date format that parses every sample; flag day/month ambiguity."""
    samples = [s for s in samples if s.strip()]
    if not samples:
        return None, False
    fits = [f for f in DATE_FORMATS if all(_try_date(s, f) for s in samples)]
    if not fits:
        return None, False
    ambiguous = "%d/%m/%Y" in fits and "%m/%d/%Y" in fits or "%d.%m.%y" in fits and "%m/%d/%y" in fits
    ambiguous = ambiguous or ("%d-%m-%Y" in fits and "%m-%d-%Y" in fits)
    return fits[0], ambiguous


def _looks_numeric(cell: str) -> bool:
    try:
        parse_amount(cell)
        return True
    except ValueError:
        return False


def guess_profile(rows: List[List[str]], delimiter: str, encoding: str = "") -> Profile:
    prof = Profile(delimiter=delimiter, encoding=encoding)
    header_idx: Optional[int] = None
    for i, row in enumerate(rows[:20]):
        kinds = [_classify_header(c) for c in row]
        if sum(1 for k in kinds if k) >= 2 and not any(_looks_numeric(c) for c in row if c.strip()):
            header_idx = i
            break
    width = max((len(r) for r in rows[:50]), default=0)
    if header_idx is not None:
        prof.header_row = header_idx
        taken: Dict[str, int] = {}
        for col, cell in enumerate(rows[header_idx]):
            kind = _classify_header(cell)
            if kind == "description":
                prof.description.append(col)
            elif kind and kind not in taken:
                taken[kind] = col
        prof.date = taken.get("date")
        prof.amount = taken.get("amount")
        prof.debit = taken.get("debit")
        prof.credit = taken.get("credit")
        prof.balance = taken.get("balance")
        data = rows[header_idx + 1:]
    else:
        prof.header_row = None
        data = rows
    sample = data[:200]

    def col_values(col: int) -> List[str]:
        return [r[col] for r in sample if col < len(r) and r[col].strip()]

    if prof.date is None:
        best = 0
        for col in range(width):
            vals = col_values(col)
            fmt, _ = detect_date_format(vals[:30])
            if fmt and len(vals) > best:
                prof.date, best = col, len(vals)
    if prof.amount is None and prof.debit is None and prof.credit is None:
        numeric = [c for c in range(width) if c != prof.date and c != prof.balance
                   and col_values(c) and all(_looks_numeric(v) for v in col_values(c))]
        if numeric:
            prof.amount = numeric[0]
    if not prof.description:
        used = {prof.date, prof.amount, prof.debit, prof.credit, prof.balance}
        text_cols = [(sum(len(v) for v in col_values(c)), c) for c in range(width)
                     if c not in used and col_values(c) and not all(_looks_numeric(v) for v in col_values(c))]
        if text_cols:
            prof.description = [max(text_cols)[1]]
    if prof.date is None:
        raise StatementError("could not find a date column; pass a profile with --profile")
    if prof.amount is None and prof.debit is None and prof.credit is None:
        raise StatementError("could not find an amount column; pass a profile with --profile")
    fmt, ambiguous = detect_date_format(col_values(prof.date)[:100])
    if fmt is None:
        raise StatementError("could not recognise the date format in column %d" % (prof.date + 1))
    prof.date_format, prof.ambiguous_dates = fmt, ambiguous
    amount_cols = [c for c in (prof.amount, prof.debit, prof.credit, prof.balance) if c is not None]
    prof.decimal = detect_decimal(v for c in amount_cols for v in col_values(c))
    return prof


# ---------------------------------------------------------------- reading

def read_rows(text: str, delimiter: str) -> List[List[str]]:
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows: List[List[str]] = []
    for row in reader:
        if len(rows) >= MAX_ROWS:
            raise StatementError("more than %d rows; split the file" % MAX_ROWS)
        if any(c.strip() for c in row):
            rows.append([c.strip() for c in row])
    return rows


def _cell(row: Sequence[str], col: Optional[int]) -> str:
    return row[col] if col is not None and col < len(row) else ""


def read_statement(data: bytes, profile: Optional[Profile] = None, encoding: str = "") -> Tuple[Profile, List[StatementRow], List[Tuple[int, str]]]:
    """Parse a statement. Returns (profile used, rows, skipped[(line, reason)])."""
    text, used_enc = decode_bytes(data, encoding or (profile.encoding if profile else ""))
    delimiter = profile.delimiter if profile else sniff_delimiter(text)
    rows = read_rows(text, delimiter)
    if not rows:
        raise StatementError("the file has no rows")
    prof = profile or guess_profile(rows, delimiter, used_enc)
    if not prof.encoding:
        prof.encoding = used_enc
    start = (prof.header_row + 1) if prof.header_row is not None else 0
    out: List[StatementRow] = []
    skipped: List[Tuple[int, str]] = []
    for idx, row in enumerate(rows[start:], start + 1):
        date = _try_date(_cell(row, prof.date), prof.date_format)
        if date is None:
            skipped.append((idx, "no valid date"))
            continue
        try:
            if prof.amount is not None:
                amount = parse_amount(_cell(row, prof.amount), prof.decimal)
            else:
                debit = _cell(row, prof.debit)
                credit = _cell(row, prof.credit)
                if not debit.strip() and not credit.strip():
                    skipped.append((idx, "no amount"))
                    continue
                d = abs(parse_amount(debit, prof.decimal)) if debit.strip() else Decimal(0)
                c = abs(parse_amount(credit, prof.decimal)) if credit.strip() else Decimal(0)
                amount = c - d
        except ValueError:
            skipped.append((idx, "unreadable amount"))
            continue
        if prof.invert:
            amount = -amount
        balance = None
        bal_text = _cell(row, prof.balance)
        if bal_text.strip():
            try:
                balance = parse_amount(bal_text, prof.decimal)
            except ValueError:
                balance = None
        desc = " ".join(p for p in (_cell(row, c).strip() for c in prof.description) if p)
        desc = " ".join(desc.split())
        out.append(StatementRow(date, desc, amount, balance, idx))
    _assign_ids(out)
    return prof, out, skipped


def _assign_ids(rows: List[StatementRow]) -> None:
    seen: Dict[Tuple[str, str, str], int] = defaultdict(int)
    for r in rows:
        base = (r.date.isoformat(), str(r.amount), normalize_text(r.description))
        seen[base] += 1
        digest = hashlib.sha256(("%s|%s|%s|%d" % (base + (seen[base],))).encode("utf-8")).hexdigest()
        r.import_id = digest[:16]


# --------------------------------------------------------------- building

def existing_import_ids(ledger: Ledger) -> set:
    ids = set()
    for t in ledger.transactions:
        if "import_id" in t.meta:
            ids.add(t.meta["import_id"])
        for p in t.postings:
            if "import_id" in p.meta:
                ids.add(p.meta["import_id"])
    return ids


def build_transactions(rows: Sequence[StatementRow], account: str, currency: str,
                       ledger: Optional[Ledger] = None, rules: Sequence[Rule] = (),
                       uncategorized_expense: str = "Expenses:Uncategorized",
                       uncategorized_income: str = "Income:Uncategorized",
                       assert_balance: bool = False) -> ImportResult:
    result = ImportResult()
    ids = existing_import_ids(ledger) if ledger else set()
    manual: Counter = Counter()
    if ledger:
        for t in ledger.transactions:
            if "import_id" in t.meta:
                continue
            for p in t.resolved():
                if p.account == account and p.number is not None:
                    manual[(t.date, p.number)] += 1
    for r in rows:
        if r.amount == 0:
            result.skipped.append((r.line, "zero amount"))
            continue
        if r.import_id in ids:
            result.duplicates.append((r, "already imported"))
            continue
        if manual[(r.date, r.amount)] > 0:
            manual[(r.date, r.amount)] -= 1
            result.duplicates.append((r, "matches an entry you already recorded"))
            continue
        rule = categorize(list(rules), r.description, r.amount)
        if rule is not None:
            counter, flag, tags = rule.account, "*", rule.tags
            payee = rule.payee or r.description
        else:
            counter = uncategorized_income if r.amount > 0 else uncategorized_expense
            flag, tags, payee = "!", (), r.description
            result.uncategorized += 1
        txn = Transaction(r.date, flag, payee, "", [
            Posting(account, r.amount, currency, meta={"import_id": r.import_id}),
            Posting(counter),
        ], tuple(tags))
        result.transactions.append(txn)
    if assert_balance and rows:
        ascending = rows[0].date <= rows[-1].date
        last = rows[-1] if ascending else rows[0]
        chronological = [r for r in rows if r.date == last.date]
        final = chronological[-1] if ascending else chronological[0]
        if final.balance is not None:
            result.assertion = BalanceAssertion(final.date + dt.timedelta(days=1), account,
                                                final.balance, currency)
    return result
