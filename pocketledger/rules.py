"""Rule-based categorisation of bank descriptions.

Rule file syntax, one rule per line, first match wins::

    # comments start with '#'
    /migros|bim|a101/           => Expenses:Groceries
    /netflix|spotify/           => Expenses:Subscriptions   payee="Streaming"
    /salary|maas|maaş/ amount>0 => Income:Salary            #work
    /atm/ amount<=-500          => Expenses:Cash

Matching ignores case, accents and the Turkish dotless i, so ``/maaş/`` also
matches ``MAAS``.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Dict, List, Optional, Tuple

from .model import Ledger, valid_account
from .money import normalize_text

MAX_PATTERN = 300
_LINE_RE = re.compile(r"^/(?P<pat>(?:[^/\\]|\\.)+)/\s*(?P<conds>.*?)\s*=>\s*(?P<acct>\S+)\s*(?P<opts>.*)$")
_COND_RE = re.compile(r"amount\s*(>=|<=|>|<|=)\s*(-?\d+(?:\.\d+)?)")
_PAYEE_RE = re.compile(r'payee\s*=\s*"([^"]*)"')
_TAG_RE = re.compile(r"(?:^|\s)#([\w\-]+)")
_OPS = {">": lambda a, b: a > b, "<": lambda a, b: a < b, ">=": lambda a, b: a >= b,
        "<=": lambda a, b: a <= b, "=": lambda a, b: a == b}


def fold_pattern(pattern: str) -> str:
    """Strip accents from a regex's literal characters (metacharacters survive)."""
    decomposed = unicodedata.normalize("NFKD", pattern)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).replace("ı", "i")


@dataclass
class Rule:
    source: str
    regex: "re.Pattern[str]"
    account: str
    conds: List[Tuple[str, Decimal]] = field(default_factory=list)
    payee: Optional[str] = None
    tags: Tuple[str, ...] = ()
    line: int = 0

    def matches(self, description: str, amount: Optional[Decimal] = None) -> bool:
        for op, bound in self.conds:
            if amount is None or not _OPS[op](amount, bound):
                return False
        return self.regex.search(normalize_text(description)) is not None


def parse_rules(text: str) -> Tuple[List[Rule], List[str]]:
    rules: List[Rule] = []
    errors: List[str] = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE_RE.match(line)
        if not m:
            errors.append("line %d: expected '/pattern/ [amount>N] => Account'" % no)
            continue
        pat = m.group("pat")
        if len(pat) > MAX_PATTERN:
            errors.append("line %d: pattern longer than %d characters" % (no, MAX_PATTERN))
            continue
        try:
            regex = re.compile(fold_pattern(pat), re.IGNORECASE)
        except re.error as e:
            errors.append("line %d: bad pattern (%s)" % (no, e))
            continue
        acct = m.group("acct")
        if not valid_account(acct):
            errors.append("line %d: invalid account %r" % (no, acct))
            continue
        conds_text = m.group("conds")
        conds = [(op, Decimal(num)) for op, num in _COND_RE.findall(conds_text)]
        leftover = _COND_RE.sub("", conds_text).strip()
        if leftover:
            errors.append("line %d: cannot understand condition %r" % (no, leftover))
            continue
        opts = m.group("opts")
        payee = _PAYEE_RE.search(opts)
        tags = tuple(_TAG_RE.findall(_PAYEE_RE.sub("", opts)))
        rules.append(Rule(pat, regex, acct, conds, payee.group(1) if payee else None, tags, no))
    return rules, errors


def categorize(rules: List[Rule], description: str, amount: Optional[Decimal] = None) -> Optional[Rule]:
    for rule in rules:
        if rule.matches(description, amount):
            return rule
    return None


def merchant_key(label: str, words: int = 2) -> str:
    """Stable grouping key: lowercase words without digit-bearing reference codes."""
    toks = [t for t in normalize_text(label).replace("*", " ").split()
            if not any(c.isdigit() for c in t) and len(t) > 1]
    return " ".join(toks[:words])


def suggest_rules(ledger: Ledger, min_count: int = 2, agreement: float = 0.8,
                  skip_prefix: str = "Expenses:Uncategorized") -> List[Tuple[str, str, int, float]]:
    """Learn ``(key, account, count, agreement)`` from already-categorised entries."""
    votes: Dict[str, Counter] = defaultdict(Counter)
    for txn in ledger.sorted_transactions():
        cats = [p for p in txn.resolved() if p.account.split(":")[0] in ("Expenses", "Income")]
        if len(cats) != 1 or cats[0].account.startswith(skip_prefix) or cats[0].account.startswith("Income:Uncategorized"):
            continue
        key = merchant_key(txn.label)
        if key:
            votes[key][cats[0].account] += 1
    out = []
    for key, counter in votes.items():
        total = sum(counter.values())
        account, n = counter.most_common(1)[0]
        if total >= min_count and n / total >= agreement:
            out.append((key, account, total, n / total))
    out.sort(key=lambda r: (-r[2], r[0]))
    return out


def rule_line(key: str, account: str) -> str:
    return "/%s/ => %s" % (re.escape(key).replace("\\ ", " "), account)


def uncategorized_summary(ledger: Ledger) -> List[Tuple[str, int, Decimal, str]]:
    """Most frequent still-uncategorised merchants: (key, count, total, currency)."""
    groups: Dict[Tuple[str, str], List[Decimal]] = defaultdict(list)
    for txn in ledger.sorted_transactions():
        for p in txn.resolved():
            if p.account in ("Expenses:Uncategorized", "Income:Uncategorized") and p.number is not None:
                groups[(merchant_key(txn.label) or txn.label, p.currency or "")].append(abs(p.number))
    rows = [(k, len(v), sum(v, Decimal(0)), cur) for (k, cur), v in groups.items()]
    rows.sort(key=lambda r: (-r[1], -r[2], r[0]))
    return rows
