"""Exact money arithmetic helpers.

Everything here uses :class:`decimal.Decimal`; floats never touch an amount.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from typing import Iterable, Optional

_ZERO_EXP = {"JPY", "KRW", "CLP", "VND", "ISK", "UGX", "PYG", "RWF", "XAF", "XOF"}
_THREE_EXP = {"BHD", "KWD", "JOD", "OMR", "TND", "IQD", "LYD"}


def exponent(currency: str) -> int:
    """Number of minor-unit digits for ``currency`` (2 unless known otherwise)."""
    cur = (currency or "").upper()
    if cur in _ZERO_EXP:
        return 0
    if cur in _THREE_EXP:
        return 3
    return 2


def quantum(currency: str) -> Decimal:
    return Decimal(1).scaleb(-exponent(currency))


def quantize(amount: Decimal, currency: str = "", rounding=ROUND_HALF_EVEN) -> Decimal:
    return amount.quantize(quantum(currency), rounding=rounding)


def tolerance(currency: str) -> Decimal:
    """Half a minor unit: the rounding slack allowed when balancing."""
    return quantum(currency) / 2


_SPACES = dict.fromkeys(map(ord, "       "), " ")
_MINUS = dict.fromkeys(map(ord, "−‒–—﹣－"), "-")
_KEEP = re.compile(r"[^\d.,\-+()\s]")


def _guess_decimal(s: str) -> Optional[str]:
    """Decide which separator is the decimal mark in a bare numeric string.

    Returns ``'.'``, ``','`` or ``None`` when the string has no decimal part
    (every separator is a thousands separator).
    """
    has_dot, has_comma = "." in s, "," in s
    if has_dot and has_comma:
        return "." if s.rfind(".") > s.rfind(",") else ","
    if not (has_dot or has_comma):
        return None
    sep = "." if has_dot else ","
    if s.count(sep) > 1:
        return None
    head, tail = s.split(sep)
    if len(tail) == 3 and 1 <= len(head) <= 3 and not head.startswith("0"):
        return None  # "1,234" / "1.234": thousands grouping
    return sep


def parse_amount(text: object, decimal: Optional[str] = None) -> Decimal:
    """Parse a human-written amount into a Decimal.

    Handles currency symbols and codes, ``(12.50)`` and trailing-minus
    negatives, non-breaking spaces and both ``1,234.56`` / ``1.234,56`` styles.
    ``decimal`` forces the decimal mark (``'.'`` or ``','``); ``None`` guesses.
    Raises ``ValueError`` on anything that is not clearly a number.
    """
    s = str(text).translate(_SPACES).translate(_MINUS).strip()
    if not s:
        raise ValueError("empty amount")
    digits = [i for i, c in enumerate(s) if c.isdigit()]
    if not digits or re.search(r"[^\d.,\s]", s[digits[0]:digits[-1] + 1]):
        # letters are fine around the number (currency codes), never inside it ("1e5")
        raise ValueError("not a number: %r" % (text,))
    s = _KEEP.sub("", s).strip()
    neg = False
    if s.startswith("(") and s.endswith(")"):
        neg, s = True, s[1:-1].strip()
    s = s.replace(" ", "")
    if s.endswith("-"):
        neg, s = not neg, s[:-1]
    elif s.startswith("-"):
        neg, s = not neg, s[1:]
    elif s.startswith("+"):
        s = s[1:]
    if not re.fullmatch(r"[\d.,]+", s) or not re.search(r"\d", s):
        raise ValueError("not a number: %r" % (text,))
    dec = decimal if decimal in (".", ",") else _guess_decimal(s)
    if dec == ".":
        s = s.replace(",", "")
    elif dec == ",":
        s = s.replace(".", "").replace(",", ".")
    else:
        s = s.replace(",", "").replace(".", "")
    if not re.fullmatch(r"\d*\.?\d*", s) or s in ("", "."):
        raise ValueError("not a number: %r" % (text,))
    try:
        value = Decimal(s)
    except InvalidOperation:
        raise ValueError("not a number: %r" % (text,))
    return -value if neg else value


def detect_decimal(samples: Iterable[str]) -> Optional[str]:
    """Look at many amount strings from one file and pick its decimal mark.

    Returns ``'.'``/``','`` when the evidence is consistent, else ``None``
    (callers then guess per value).
    """
    votes = set()
    for raw in samples:
        s = _KEEP.sub("", str(raw).translate(_SPACES)).strip().strip("()+-").replace(" ", "")
        if not s or not re.fullmatch(r"[\d.,]+", s):
            continue
        has_dot, has_comma = "." in s, "," in s
        if has_dot and has_comma:
            votes.add("." if s.rfind(".") > s.rfind(",") else ",")
        elif has_dot or has_comma:
            sep = "." if has_dot else ","
            if s.count(sep) > 1:
                votes.add("," if sep == "." else ".")
            elif len(s.split(sep)[1]) != 3:
                votes.add(sep)
    return votes.pop() if len(votes) == 1 else None


def plain(number: Decimal) -> str:
    """Decimal as text without exponent notation."""
    text = format(number, "f")
    return "0" if text in ("-0", "") else text


def fmt_num(amount: Decimal, currency: str = "", group: bool = True) -> str:
    q = quantize(amount, currency)
    if q == 0:
        q = abs(q)
    return format(q, ",.%df" % exponent(currency) if group else ".%df" % exponent(currency))


def fmt_money(amount: Decimal, currency: str = "", group: bool = True) -> str:
    text = fmt_num(amount, currency, group)
    return "%s %s" % (text, currency) if currency else text


def normalize_text(text: str) -> str:
    """Accent-, case- and Turkish-dotless-i-insensitive form used for matching."""
    decomposed = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(c for c in decomposed if not unicodedata.combining(c))
    return " ".join(stripped.replace("ı", "i").casefold().split())
