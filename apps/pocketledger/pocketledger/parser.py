"""Reader and writer for the plain-text ledger format.

Format (one directive per line, postings indented)::

    option "reporting_currency" "TRY"
    2026-01-01 open Assets:Bank:Checking TRY
    2026-01-05 * "Migros" "weekly shopping" #food
      Expenses:Groceries     540.20 TRY
      Assets:Bank:Checking
    2026-01-31 balance Assets:Bank:Checking 12500.00 TRY
    2026-01-01 price USD 32.50 TRY
    budget Expenses:Groceries 6000 TRY monthly
    include "more.ledger"

A posting without an amount receives whatever balances the transaction.
Lines starting with ``;`` or ``#`` are comments.
"""

from __future__ import annotations

import datetime as dt
import os
import re
from decimal import Decimal
from typing import List, NamedTuple, Optional, Sequence, Tuple

from .model import (BalanceAssertion, Budget, Issue, Ledger, Open, Posting, Price,
                    Transaction, valid_account)
from .money import parse_amount, plain

MAX_INCLUDE_DEPTH = 16
_TOKEN_RE = re.compile(r'\s*(?:"((?:[^"\\]|\\.)*)"|(\S+))')
_DATE_RE = re.compile(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$")
_NUM_CUR_RE = re.compile(r"^(?P<num>[-+]?[\d,]*\.?\d+)\s*(?P<cur>[A-Z][A-Z0-9_']{0,23})?$")
_META_RE = re.compile(r"^([a-z][\w\-]*):(?:\s+(.*))?$")
_PERIODS = ("weekly", "monthly", "quarterly", "yearly")


class Tok(NamedTuple):
    text: str
    quoted: bool


class ParseError(Exception):
    pass


def tokenize(s: str) -> List[Tok]:
    toks: List[Tok] = []
    pos = 0
    while True:
        m = _TOKEN_RE.match(s, pos)
        if not m or m.end() == pos:
            break
        if m.group(1) is not None:
            toks.append(Tok(re.sub(r"\\(.)", r"\1", m.group(1)), True))
        else:
            word = m.group(2)
            if word.startswith(";"):
                break
            if word.startswith('"'):
                raise ParseError("unterminated string")
            toks.append(Tok(word, False))
        pos = m.end()
    return toks


def parse_date(text: str) -> dt.date:
    m = _DATE_RE.match(text)
    if not m:
        raise ParseError("expected a date like 2026-01-31, got %r" % text)
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise ParseError("invalid date %r" % text)


def _amount_tokens(toks: Sequence[Tok], default_currency: Optional[str]) -> Tuple[Decimal, str]:
    text = " ".join(t.text for t in toks)
    m = _NUM_CUR_RE.match(text)
    if not m:
        raise ParseError("cannot read amount %r (expected e.g. 12.50 USD)" % text)
    cur = m.group("cur") or default_currency
    if not cur:
        raise ParseError("amount %r has no currency" % text)
    try:
        number = parse_amount(m.group("num"), decimal=".")
    except ValueError:
        raise ParseError("cannot read amount %r" % text)
    return number, cur


def _parse_posting(stripped: str, default_currency: Optional[str]) -> Posting:
    toks = tokenize(stripped)
    if not toks:
        raise ParseError("empty posting")
    if toks[0].text in ("*", "!") and len(toks) > 1:
        toks = toks[1:]
    account = toks[0].text
    if not valid_account(account):
        raise ParseError("invalid account name %r (must start with Assets, Liabilities, "
                         "Equity, Income or Expenses and use Capitalized:Parts)" % account)
    rest = toks[1:]
    if not rest:
        return Posting(account)
    price = None
    for i, t in enumerate(rest):
        if t.text == "@" and not t.quoted:
            if i == 0 or i == len(rest) - 1:
                raise ParseError("'@' needs an amount on both sides")
            number, cur = _amount_tokens(rest[:i], default_currency)
            p_number, p_cur = _amount_tokens(rest[i + 1:], None)
            if p_number <= 0:
                raise ParseError("price must be positive")
            return Posting(account, number, cur, (p_number, p_cur))
    number, cur = _amount_tokens(rest, default_currency)
    return Posting(account, number, cur, price)


class _Parser:
    def __init__(self, root: str):
        self.root_dir = os.path.dirname(os.path.realpath(root)) if root else os.getcwd()
        self.ledger = Ledger()

    def issue(self, severity: str, code: str, message: str, file: str, line: int) -> None:
        self.ledger.issues.append(Issue(severity, code, message, file, line))

    def parse_text(self, text: str, filename: str, stack: Tuple[str, ...]) -> None:
        lines = text.splitlines()
        i, n = 0, len(lines)
        while i < n:
            raw = lines[i]
            lineno = i + 1
            stripped = raw.strip()
            i += 1
            if not stripped or stripped[0] in ";#":
                continue
            if raw[0] in " \t":
                self.issue("error", "stray-indent", "indented line outside a transaction", filename, lineno)
                continue
            try:
                consumed = self._directive(stripped, lines, i, filename, lineno, stack)
            except ParseError as e:
                self.issue("error", "syntax", str(e), filename, lineno)
                consumed = 0
                while i + consumed < n and lines[i + consumed][:1] in (" ", "\t"):
                    consumed += 1
            i += consumed

    def _directive(self, stripped, lines, i, filename, lineno, stack) -> int:
        toks = tokenize(stripped)
        head = toks[0].text
        if head == "option" and not toks[0].quoted:
            if len(toks) != 3:
                raise ParseError('expected: option "name" "value"')
            self.ledger.options[toks[1].text] = toks[2].text
            return 0
        if head == "include" and not toks[0].quoted:
            if len(toks) != 2:
                raise ParseError('expected: include "file"')
            self._include(toks[1].text, filename, lineno, stack)
            return 0
        if head == "budget" and not toks[0].quoted:
            self._budget(toks[1:])
            return 0
        date = parse_date(head)
        if len(toks) < 2:
            raise ParseError("nothing after the date")
        kind = toks[1].text if not toks[1].quoted else ""
        if kind in ("open", "close", "price", "balance"):
            self._dated(kind, date, toks[2:], filename, lineno)
            return 0
        return self._transaction(date, toks[1:], lines, i, filename, lineno)

    def _include(self, name: str, filename: str, lineno: int, stack) -> None:
        base = os.path.dirname(os.path.realpath(filename)) if os.path.exists(filename) else self.root_dir
        target = os.path.realpath(os.path.join(base, name))
        root = self.root_dir
        if not (target == root or target.startswith(root + os.sep)):
            raise ParseError("include %r is outside the ledger directory" % name)
        if target in stack:
            raise ParseError("include cycle: %s" % name)
        if len(stack) >= MAX_INCLUDE_DEPTH:
            raise ParseError("includes nested deeper than %d" % MAX_INCLUDE_DEPTH)
        try:
            with open(target, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as e:
            raise ParseError("cannot read include %r: %s" % (name, e.strerror))
        self.parse_text(text, target, stack + (target,))

    def _budget(self, toks: Sequence[Tok]) -> None:
        if len(toks) not in (3, 4):
            raise ParseError("expected: budget ACCOUNT AMOUNT CUR [weekly|monthly|quarterly|yearly]")
        account = toks[0].text.rstrip(":")
        if not valid_account(account) and account not in ("Expenses", "Income"):
            raise ParseError("invalid budget account %r" % account)
        number, cur = _amount_tokens(toks[1:3], None)
        period = toks[3].text if len(toks) == 4 else "monthly"
        if period not in _PERIODS:
            raise ParseError("budget period must be one of %s" % ", ".join(_PERIODS))
        if number <= 0:
            raise ParseError("budget must be positive")
        self.ledger.budgets.append(Budget(account, number, cur, period))

    def _dated(self, kind, date, toks, filename, lineno) -> None:
        led = self.ledger
        if kind in ("open", "close"):
            if not toks:
                raise ParseError("expected an account after '%s'" % kind)
            account = toks[0].text
            if not valid_account(account):
                raise ParseError("invalid account name %r" % account)
            if kind == "open":
                if account in led.opens:
                    raise ParseError("account %s opened twice" % account)
                cur = tuple(c for c in toks[1].text.replace(",", " ").split()) if len(toks) > 1 else ()
                led.opens[account] = Open(date, account, cur)
            else:
                led.closes[account] = date
        elif kind == "price":
            if len(toks) < 3:
                raise ParseError("expected: DATE price BASE RATE QUOTE")
            rate, quote = _amount_tokens(toks[1:], None)
            if rate <= 0:
                raise ParseError("price must be positive")
            led.prices.append(Price(date, toks[0].text, rate, quote))
        else:
            if len(toks) < 3:
                raise ParseError("expected: DATE balance ACCOUNT AMOUNT CUR")
            account = toks[0].text
            if not valid_account(account):
                raise ParseError("invalid account name %r" % account)
            number, cur = _amount_tokens(toks[1:], None)
            led.assertions.append(BalanceAssertion(date, account, number, cur, filename, lineno))

    def _transaction(self, date, toks, lines, i, filename, lineno) -> int:
        flag, strings, tags, links = "*", [], [], []
        for t in toks:
            if t.quoted:
                strings.append(t.text)
            elif t.text in ("*", "!") and not strings and not tags:
                flag = t.text
            elif t.text.startswith("#") and len(t.text) > 1:
                tags.append(t.text[1:])
            elif t.text.startswith("^") and len(t.text) > 1:
                links.append(t.text[1:])
            else:
                raise ParseError("unexpected %r in transaction header (strings must be quoted)" % t.text)
        if len(strings) > 2:
            raise ParseError("at most two strings (payee, narration) allowed")
        payee = strings[0] if strings else ""
        narration = strings[1] if len(strings) == 2 else ""
        txn = Transaction(date, flag, payee, narration, [], tuple(tags), tuple(links), {}, filename, lineno)
        n = len(lines)
        consumed = 0
        last_indent = None
        bad = False
        default_currency = self.ledger.options.get("default_currency")
        while i + consumed < n:
            raw = lines[i + consumed]
            if not raw.strip():
                break
            if raw[0] not in " \t":
                break
            consumed += 1
            body = raw.strip()
            if body.startswith(";"):
                continue
            indent = len(raw) - len(raw.lstrip())
            m = _META_RE.match(body)
            if m and not body[0].isupper():
                value = (m.group(2) or "").strip()
                if len(value) >= 2 and value[0] == value[-1] == '"':
                    value = value[1:-1]
                target = txn.postings[-1].meta if txn.postings and last_indent is not None \
                    and indent > last_indent else txn.meta
                target[m.group(1)] = value
                continue
            try:
                posting = _parse_posting(body, default_currency)
            except ParseError as e:
                self.issue("error", "syntax", str(e), filename, i + consumed)
                bad = True
                continue
            posting.line = i + consumed
            txn.postings.append(posting)
            last_indent = indent
        if bad:
            return consumed
        if not txn.postings:
            self.issue("error", "syntax", "transaction has no postings", filename, lineno)
            return consumed
        self.ledger.transactions.append(txn)
        return consumed


def parse_text(text: str, filename: str = "<string>", root: Optional[str] = None) -> Ledger:
    p = _Parser(root or "")
    p.parse_text(text, filename, ())
    return p.ledger


def parse_file(path: str) -> Ledger:
    real = os.path.realpath(path)
    with open(real, encoding="utf-8") as fh:
        text = fh.read()
    p = _Parser(real)
    p.parse_text(text, real, (real,))
    return p.ledger


# ---------------------------------------------------------------- writing

def _q(s: str) -> str:
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def format_transaction(txn: Transaction, width: int = 0) -> str:
    head = [txn.date.isoformat(), txn.flag]
    if txn.payee or txn.narration:
        head.append(_q(txn.payee))
        if txn.narration:
            head.append(_q(txn.narration))
    head.extend("#" + t for t in txn.tags)
    head.extend("^" + t for t in txn.links)
    out = [" ".join(head)]
    for k, v in txn.meta.items():
        out.append("  %s: %s" % (k, _q(v)))
    name_w = max([len(p.account) for p in txn.postings] + [width])
    for p in txn.postings:
        if p.number is None:
            out.append("  " + p.account)
        else:
            amount = "%s %s" % (plain(p.number), p.currency)
            if p.price is not None:
                amount += " @ %s %s" % (plain(p.price[0]), p.price[1])
            out.append("  %s  %s" % (p.account.ljust(name_w), amount))
        for k, v in p.meta.items():
            out.append("    %s: %s" % (k, _q(v)))
    return "\n".join(out)


def format_ledger(ledger: Ledger) -> str:
    """Canonical text of a whole ledger (directives, then sorted transactions)."""
    out: List[str] = []
    for k, v in sorted(ledger.options.items()):
        out.append("option %s %s" % (_q(k), _q(v)))
    for o in sorted(ledger.opens.values(), key=lambda o: (o.date, o.account)):
        cur = " " + ",".join(o.currencies) if o.currencies else ""
        out.append("%s open %s%s" % (o.date.isoformat(), o.account, cur))
    for acct, d in sorted(ledger.closes.items(), key=lambda kv: (kv[1], kv[0])):
        out.append("%s close %s" % (d.isoformat(), acct))
    for b in ledger.budgets:
        out.append("budget %s %s %s %s" % (b.account, plain(b.number), b.currency, b.period))
    for pr in sorted(ledger.prices, key=lambda p: (p.date, p.base, p.quote)):
        out.append("%s price %s %s %s" % (pr.date.isoformat(), pr.base, plain(pr.rate), pr.quote))
    if out:
        out.append("")
    entries = [(t.date, 0, format_transaction(t)) for t in ledger.transactions]
    entries += [(a.date, 1, "%s balance %s %s %s" % (a.date.isoformat(), a.account, plain(a.number), a.currency))
                for a in ledger.assertions]
    entries.sort(key=lambda e: (e[0], e[1]))
    for _, _, block in entries:
        out.append(block)
        if "\n" in block:
            out.append("")
    return "\n".join(out).rstrip() + "\n"
