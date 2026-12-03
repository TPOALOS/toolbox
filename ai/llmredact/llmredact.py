#!/usr/bin/env python3
"""llmredact - take personal data and secrets out of a text before it goes to an AI chat, and put them back afterwards.

Each value becomes a placeholder such as [EMAIL_1]; the same value always gets the same placeholder, so the model can
still tell that two mentions are one address. The placeholders and their values can be kept in a map file, which
`restore` uses to put the values back into the model's answer. Nothing is sent anywhere. Standard library only.

What it finds: e-mail addresses, phone numbers, Turkish ID numbers (checked), IBANs (checked), card numbers (checked),
IP addresses, URLs with a password, private keys, JWTs, API keys of well-known services and `password = ...` lines.
It does not find names, street addresses or anything said in plain words.

Exit codes: 0 = done, 1 = `check` found something, 2 = usage error.
"""
import argparse
import json
import os
import re
import sys

__version__ = "1.0.0"

PLACEHOLDER = re.compile(r"\[([A-Z]+)_(\d+)\]")


def _luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _tckn(d):
    """The Turkish identity number: 11 digits, no leading zero, two check digits."""
    if len(d) != 11 or d[0] == "0" or len(set(d)) == 1:
        return False
    n = [int(c) for c in d]
    return (sum(n[0:9:2]) * 7 - sum(n[1:8:2])) % 10 == n[9] and sum(n[:10]) % 10 == n[10]


def _iban(text):
    s = re.sub(r"\s", "", text).upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def _card(text):
    d = re.sub(r"[ -]", "", text)
    return 13 <= len(d) <= 19 and d[0] in "23456" and _luhn(d)


def _phone(text):
    d = re.sub(r"\D", "", text)
    if not 10 <= len(d) <= 15:
        return False
    # a bare run of digits is an order or account number, unless it starts as phone numbers are dialled
    if text.isdigit() and not text.startswith("0"):
        return False
    # a date or a version number is not a phone number
    return not re.fullmatch(r"(19|20)\d\d[-./]\d\d[-./]\d\d", text.strip())


def _ipv4(text):
    parts = text.split(".")
    return all(p.isdigit() and int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in parts) and text not in ("127.0.0.1", "0.0.0.0")


# (kind, pattern, check, group): checked kinds are only taken when the check passes, so that ordinary numbers stay.
# Earlier rules win where two would match the same text.
RULES = [
    ("KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), None, 0),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None, 0),
    ("SECRET", re.compile(r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}"
                          r"|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{20,})"), None, 0),
    ("SECRET", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{4,})"), None, 1),
    ("SECRET", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]+)@"), None, 1),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), None, 0),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban, 0),
    ("CARD", re.compile(r"(?<![\d-])\d{4}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?(?![\d-])"), _card, 0),
    ("ID", re.compile(r"(?<!\d)\d{11}(?!\d)"), _tckn, 0),
    ("PHONE", re.compile(r"(?<![\w.+])(?:\+\d{1,3}[ .-]?)?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,4}(?![\w.])"), _phone, 0),
    ("IP", re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"), _ipv4, 0),
    ("IP", re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![\w:])|(?<![\w:])(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?![\w:])"), None, 0),
]
KINDS = sorted({r[0] for r in RULES})


def find(text, kinds=None):
    """-> [(start, end, kind)] without overlaps, in order."""
    taken = []
    for kind, rx, check, group in RULES:
        if kinds and kind not in kinds:
            continue
        for m in rx.finditer(text):
            s, e = m.span(group)
            if s < 0 or (check and not check(m.group(group))):
                continue
            if any(s < te and ts < e for ts, te, _ in taken):
                continue
            taken.append((s, e, kind))
    return sorted(taken)


class Map:
    """Placeholders and their values. One value keeps one placeholder."""

    def __init__(self, items=None):
        self.items = dict(items or {})
        self.by_value = {v: k for k, v in self.items.items()}

    def placeholder(self, kind, value):
        if value not in self.by_value:
            n = 1 + max([int(m.group(2)) for m in map(PLACEHOLDER.fullmatch, self.items) if m and m.group(1) == kind] or [0])
            p = "[%s_%d]" % (kind, n)
            self.items[p] = value
            self.by_value[value] = p
        return self.by_value[value]


def redact(text, mapping=None, kinds=None):
    """-> (redacted text, Map, [(kind, placeholder)] in order)."""
    mapping = mapping or Map()
    out, at, found = [], 0, []
    for s, e, kind in find(text, kinds):
        p = mapping.placeholder(kind, text[s:e])
        out.append(text[at:s])
        out.append(p)
        found.append((kind, p))
        at = e
    out.append(text[at:])
    return "".join(out), mapping, found


def restore(text, mapping):
    """Puts the values back. -> (text, placeholders that the map does not know)."""
    unknown = []

    def back(m):
        if m.group(0) in mapping.items:
            return mapping.items[m.group(0)]
        unknown.append(m.group(0))
        return m.group(0)

    return PLACEHOLDER.sub(back, text), unknown


def load_map(path):
    if not path or not os.path.exists(path):
        return Map()
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in items.items()):
        raise ValueError("%s is not a map written by llmredact" % path)
    return Map(items)


def save_map(path, mapping):
    """Only the owner may read it: it holds the very values that were taken out."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"llmredact": 1, "items": mapping.items}, fh, ensure_ascii=False, indent=1)
    os.chmod(path, 0o600)


def read(path, stdin):
    if path in (None, "-"):
        return (stdin or sys.stdin).read()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main(argv=None, stdin=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="llmredact", description="Take personal data and secrets out of a text for an AI chat, and put them back.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("redact", help="print the text with placeholders")
    r.add_argument("file", nargs="?", default="-")
    r.add_argument("--map", help="keep the values in this file, for restore; it is created readable by you only")
    r.add_argument("--only", help="comma-separated kinds: " + ", ".join(KINDS))
    r.add_argument("--json", action="store_true", help="print the text and what was taken out, as JSON")
    b = sub.add_parser("restore", help="put the values back into a text, such as the answer of the model")
    b.add_argument("file", nargs="?", default="-")
    b.add_argument("--map", required=True)
    c = sub.add_parser("check", help="only say what would be taken out (exit 1 when something is found)")
    c.add_argument("file", nargs="?", default="-")
    c.add_argument("--only")
    c.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        kinds = None
        if getattr(a, "only", None):
            kinds = {k.strip().upper() for k in a.only.split(",") if k.strip()}
            if not kinds <= set(KINDS):
                raise ValueError("unknown kind(s): %s (known: %s)" % (", ".join(sorted(kinds - set(KINDS))), ", ".join(KINDS)))
        text = read(a.file, stdin)
        if a.cmd == "restore":
            back, unknown = restore(text, load_map(a.map))
            out.write(back)
            if unknown:
                sys.stderr.write("llmredact: not in the map: %s\n" % ", ".join(sorted(set(unknown))))
            return 0
        mapping = load_map(a.map) if a.cmd == "redact" and a.map else Map()
        clean, mapping, found = redact(text, mapping, kinds)
        counts = {}
        for kind, _ in found:
            counts[kind] = counts.get(kind, 0) + 1
        if a.cmd == "check":
            if a.json:
                out.write(json.dumps({"found": counts}, indent=1) + "\n")
            elif counts:
                out.write("would take out: " + ", ".join("%d %s" % (n, k.lower()) for k, n in sorted(counts.items())) + "\n")
            else:
                out.write("nothing found\n")
            return 1 if counts else 0
        if a.map:
            save_map(a.map, mapping)
        if a.json:
            out.write(json.dumps({"text": clean, "found": counts}, ensure_ascii=False, indent=1) + "\n")
        else:
            out.write(clean)
            if counts:
                sys.stderr.write("llmredact: took out " + ", ".join("%d %s" % (n, k.lower()) for k, n in sorted(counts.items())) + "\n")
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write("llmredact: error: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
