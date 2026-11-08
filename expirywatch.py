#!/usr/bin/env python3
"""expirywatch - never be surprised by an expiry date again.

Keep one plain text file of things that expire (passport, domain, TLS certificate, driving licence,
insurance, API key, subscription) and let cron or your shell tell you what is coming up:

    # expiries.txt:  DATE  NAME  [warn=DAYS] [crit=DAYS] [every=1y]   # comment
    2027-03-01  Passport
    2026-12-15  Domain example.com   warn=90 crit=30
    2026-11-20  Car insurance        every=1y

    expirywatch check          # exit 1 if anything is due soon or expired
    expirywatch list
    expirywatch add 2027-06-30 "Health insurance" --every 1y

Offline, standard library only. Exit codes: check = 0 nothing due, 1 something is due/expired;
2 = usage error or unreadable file.
"""
import argparse
import calendar
import datetime
import json
import os
import re
import sys

__version__ = "1.0.0"
DEFAULT_FILE = "expiries.txt"
DEFAULT_WARN, DEFAULT_CRIT = 60, 14
OPTION_RE = re.compile(r"^(warn|crit|every)=(\S+)$")
EVERY_RE = re.compile(r"^(\d{1,3})([dwmy])$")
ORDER = {"EXPIRED": 0, "CRIT": 1, "WARN": 2, "OK": 3}


class FormatError(ValueError):
    pass


def add_months(d, months):
    y, m = divmod(d.year * 12 + d.month - 1 + months, 12)
    m += 1
    return datetime.date(y, m, min(d.day, calendar.monthrange(y, m)[1]))


def advance(d, every):
    n, unit = int(every[:-1]), every[-1]
    if unit == "d":
        return d + datetime.timedelta(days=n)
    if unit == "w":
        return d + datetime.timedelta(weeks=n)
    return add_months(d, n if unit == "m" else 12 * n)


def parse_line(line, no):
    """-> entry dict or None for blank/comment lines. Raises FormatError with the line number."""
    text = line.split("#", 1)[0].strip()
    if not text:
        return None
    parts = text.split()
    try:
        date = datetime.date.fromisoformat(parts[0])
    except ValueError:
        raise FormatError("line %d: expected a date like 2027-03-01 first, got %r" % (no, parts[0]))
    opts, words = {}, parts[1:]
    while words and OPTION_RE.match(words[-1]):
        key, value = OPTION_RE.match(words.pop()).groups()
        opts[key] = value
    if not words:
        raise FormatError("line %d: missing a name after the date" % no)
    entry = {"line": no, "date": date, "name": " ".join(words), "warn": None, "crit": None, "every": None}
    for key in ("warn", "crit"):
        if key in opts:
            if not opts[key].isdigit():
                raise FormatError("line %d: %s= needs a whole number of days" % (no, key))
            entry[key] = int(opts[key])
    if "every" in opts:
        if not EVERY_RE.match(opts["every"]) or int(opts["every"][:-1]) == 0:
            raise FormatError("line %d: every= needs a number and d, w, m or y (for example every=1y)" % no)
        entry["every"] = opts["every"]
    if entry["warn"] is not None and entry["crit"] is not None and entry["crit"] > entry["warn"]:
        raise FormatError("line %d: crit= must not be larger than warn=" % no)
    return entry


def parse_text(text):
    entries, errors = [], []
    for no, line in enumerate(text.splitlines(), 1):
        try:
            entry = parse_line(line, no)
        except FormatError as exc:
            errors.append(str(exc))
            continue
        if entry:
            entries.append(entry)
    return entries, errors


def evaluate(entry, today, warn=DEFAULT_WARN, crit=DEFAULT_CRIT):
    """Add days_left / status (and the rolled-forward date for recurring items)."""
    date, rolled = entry["date"], False
    if entry["every"]:
        while date < today:
            date = advance(date, entry["every"])
            rolled = True
    w = entry["warn"] if entry["warn"] is not None else warn
    c = entry["crit"] if entry["crit"] is not None else min(crit, w)
    days = (date - today).days
    status = "EXPIRED" if days < 0 else "CRIT" if days <= c else "WARN" if days <= w else "OK"
    return dict(entry, due=date, days_left=days, status=status, recurring=bool(entry["every"]), rolled=rolled)


def describe(item):
    d = item["days_left"]
    if d < 0:
        when = "expired %d day%s ago" % (-d, "" if d == -1 else "s")
    elif d == 0:
        when = "expires TODAY"
    elif d == 1:
        when = "expires tomorrow"
    else:
        when = "in %d days" % d
    extra = " (renews every %s)" % item["every"] if item["recurring"] else ""
    return "%-7s %s  %-34s %s%s" % (item["status"], item["due"].isoformat(), item["name"], when, extra)


def read_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_text(fh.read())
    except OSError as exc:
        raise OSError("cannot read %s: %s" % (path, exc.strerror or exc))


def to_json(item):
    return {"name": item["name"], "due": item["due"].isoformat(), "days_left": item["days_left"],
            "status": item["status"], "recurring": item["recurring"], "line": item["line"]}


def append_entry(path, date, name, warn=None, crit=None, every=None):
    """Validate and append one line; refuses exact duplicates. Returns the line written."""
    if "#" in name or "\n" in name:
        raise FormatError("the name must not contain '#' or line breaks")
    parts = [date, name]
    for key, value in (("warn", warn), ("crit", crit), ("every", every)):
        if value is not None:
            parts.append("%s=%s" % (key, value))
    line = "  ".join(parts)
    entry = parse_line(line, 0)
    if entry is None:
        raise FormatError("nothing to add")
    existing = []
    if os.path.exists(path):
        existing, _ = read_file(path)
    if any(e["date"] == entry["date"] and e["name"].lower() == entry["name"].lower() for e in existing):
        raise FormatError("%s on %s is already in the file" % (entry["name"], date))
    needs_newline = False
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            needs_newline = fh.read(1) != b"\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(("\n" if needs_newline else "") + line + "\n")
    return line


def main(argv=None):
    ap = argparse.ArgumentParser(description="Track things that expire and get warned in time.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--file", help="expiry file (default: $EXPIRYWATCH_FILE or ./expiries.txt)")
    common.add_argument("--warn", type=int, default=DEFAULT_WARN, help="warn this many days ahead (default 60)")
    common.add_argument("--crit", type=int, default=DEFAULT_CRIT, help="critical this many days ahead (default 14)")
    common.add_argument("--today", help="pretend today is YYYY-MM-DD")
    common.add_argument("--json", action="store_true")
    c = sub.add_parser("check", parents=[common], help="show what is due soon; exit 1 if anything is")
    c.add_argument("--all", action="store_true", help="also show items that are fine")
    l = sub.add_parser("list", parents=[common], help="show everything, soonest first")
    l.add_argument("--within", type=int, metavar="DAYS", help="only items due within this many days")
    a = sub.add_parser("add", parents=[common], help="append an item to the file")
    a.add_argument("date", help="YYYY-MM-DD")
    a.add_argument("name")
    a.add_argument("--every", help="renews on a schedule, e.g. 1y, 6m, 4w")
    a.add_argument("--item-warn", type=int, dest="item_warn", help="warn days for this item only")
    a.add_argument("--item-crit", type=int, dest="item_crit", help="critical days for this item only")
    args = ap.parse_args(argv)
    path = args.file or os.environ.get("EXPIRYWATCH_FILE") or DEFAULT_FILE
    try:
        today = datetime.date.fromisoformat(args.today) if args.today else datetime.date.today()
        if args.cmd == "add":
            line = append_entry(path, args.date, args.name, args.item_warn, args.item_crit, args.every)
            print("added to %s: %s" % (path, line))
            return 0
        entries, errors = read_file(path)
    except (ValueError, OSError) as exc:
        print("expirywatch: %s" % exc, file=sys.stderr)
        return 2
    for err in errors:
        print("expirywatch: %s: %s" % (path, err), file=sys.stderr)
    if errors:
        return 2
    items = sorted((evaluate(e, today, args.warn, args.crit) for e in entries), key=lambda i: (i["due"], i["name"]))
    due = [i for i in items if i["status"] != "OK"]
    if args.cmd == "list":
        shown = [i for i in items if args.within is None or i["days_left"] <= args.within]
    else:
        shown = items if args.all else due
    if args.json:
        print(json.dumps([to_json(i) for i in shown], indent=2))
    else:
        for i in shown:
            print(describe(i))
        if args.cmd == "check" and not shown:
            print("nothing expires within %d days (%d item%s tracked)" % (args.warn, len(items), "" if len(items) == 1 else "s"))
        if args.cmd == "list" and not shown:
            print("nothing to show")
    return 1 if args.cmd == "check" and due else 0


if __name__ == "__main__":
    sys.exit(main())
