"""Command line interface."""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import io
import json
import os
import sys
from decimal import Decimal, InvalidOperation
from typing import Any, List, Optional, Sequence

from . import DISCLAIMER, __version__
from .demo import RULES as DEMO_RULES, make_ledger, make_statement
from .engine import Inventory, add_months, balances, iter_postings, month_start, under
from .htmlreport import build_report
from .importers import Profile, StatementError, build_transactions, read_statement
from .model import Ledger, valid_account
from .money import fmt_money, fmt_num, normalize_text
from .parser import format_ledger, format_transaction, parse_date, parse_file, ParseError
from .planning import affordable_principal, compare_extra, growth, monthly_payment, schedule, years_to_independence
from .reports import Analyzer, account_tree
from .rules import parse_rules, rule_line, suggest_rules, uncategorized_summary
from .validate import validate

TEMPLATE = '''; pocketledger ledger. Plain text, yours to edit. `pocketledger check` validates it.
option "reporting_currency" "{cur}"

{d} open Assets:Bank:Checking  {cur}
{d} open Assets:Cash           {cur}
{d} open Liabilities:CreditCard {cur}
{d} open Equity:Opening        {cur}
{d} open Income:Salary         {cur}
{d} open Expenses:Groceries    {cur}
{d} open Expenses:Rent         {cur}
{d} open Expenses:Uncategorized {cur}
{d} open Income:Uncategorized  {cur}

budget Expenses:Groceries 5000 {cur} monthly

{d} * "Opening balances"
  Assets:Bank:Checking   1000.00 {cur}
  Equity:Opening

{d} * "Example employer" "salary"
  Assets:Bank:Checking   3000.00 {cur}
  Income:Salary

{d} * "Example market" "weekly shopping"
  Expenses:Groceries   120.50 {cur}
  Assets:Bank:Checking
'''


def jsonable(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, (dt.date, dt.datetime)):
        return obj.isoformat()
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return jsonable(dataclasses.asdict(obj))
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [jsonable(v) for v in obj]
    return obj


def table(headers: Sequence[str], rows: Sequence[Sequence[str]], right: Sequence[int] = ()) -> str:
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))

    def line(cells):
        return "  ".join(c.rjust(widths[i]) if i in right else c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out += [line(r) for r in rows]
    return "\n".join(out)


def pct(x: Optional[Decimal]) -> str:
    return "n/a" if x is None else "%.0f%%" % (float(x) * 100)


def ymd(text: str) -> dt.date:
    try:
        return parse_date(text)
    except ParseError as e:
        raise argparse.ArgumentTypeError(str(e))


def ym(text: str) -> dt.date:
    try:
        y, m = text.split("-")
        return dt.date(int(y), int(m), 1)
    except (ValueError, TypeError):
        raise argparse.ArgumentTypeError("expected YYYY-MM, got %r" % text)


def dec(text: str) -> Decimal:
    try:
        v = Decimal(text)
    except InvalidOperation:
        raise argparse.ArgumentTypeError("not a number: %r" % text)
    if not v.is_finite():
        raise argparse.ArgumentTypeError("not a finite number: %r" % text)
    return v


class CliError(Exception):
    pass


def ledger_path(args) -> str:
    return args.file or os.environ.get("POCKETLEDGER_FILE") or "main.ledger"


def load(args) -> Ledger:
    path = ledger_path(args)
    try:
        return parse_file(path)
    except FileNotFoundError:
        raise CliError("ledger file not found: %s (use -f FILE, or `pocketledger init`)" % path)
    except (OSError, UnicodeDecodeError) as e:
        raise CliError("cannot read %s: %s" % (path, e))


def analyzer(args, ledger: Ledger) -> Analyzer:
    return Analyzer(ledger, args.currency, args.today)


def emit(args, data: Any, text: str) -> None:
    if args.json:
        print(json.dumps(jsonable(data), indent=2, ensure_ascii=False))
    else:
        print(text)


def write_new(path: str, text: str) -> None:
    """Create ``path`` but never overwrite an existing file."""
    try:
        with open(path, "x", encoding="utf-8") as fh:
            fh.write(text)
    except FileExistsError:
        raise CliError("%s already exists; not overwriting" % path)


def safe_replace(path: str, new_text: str) -> None:
    """Replace ``path`` atomically, keeping the previous version as ``path.bak``."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(new_text)
    if os.path.exists(path):
        with open(path, "rb") as src, open(path + ".bak", "wb") as dst:
            dst.write(src.read())
    os.replace(tmp, path)


# ---------------------------------------------------------------- commands

def cmd_init(args) -> int:
    os.makedirs(args.dir, exist_ok=True)
    cur = args.currency or "USD"
    write_new(os.path.join(args.dir, "main.ledger"), TEMPLATE.format(cur=cur.upper(), d=dt.date.today().isoformat()))
    write_new(os.path.join(args.dir, "rules.txt"), "# /pattern/ => Account   (see README)\n"
              "/market|grocer/ => Expenses:Groceries\n/salary/ amount>0 => Income:Salary\n")
    print("created %s and %s" % (os.path.join(args.dir, "main.ledger"), os.path.join(args.dir, "rules.txt")))
    print("next: pocketledger -f %s check" % os.path.join(args.dir, "main.ledger"))
    return 0


def cmd_demo(args) -> int:
    os.makedirs(args.dir, exist_ok=True)
    end = args.today or dt.date(2026, 10, 31)
    write_new(os.path.join(args.dir, "main.ledger"), make_ledger(end))
    write_new(os.path.join(args.dir, "rules.txt"), DEMO_RULES)
    write_new(os.path.join(args.dir, "statement.csv"), make_statement(end))
    print("wrote synthetic example data (a fictional person) to %s" % args.dir)
    print("try:  cd %s && pocketledger --today %s report -o report.html" % (args.dir, end.isoformat()))
    return 0


def cmd_check(args) -> int:
    ledger = load(args)
    issues = validate(ledger, args.today or dt.date.today())
    errors = [i for i in issues if i.severity == "error"]
    if args.json:
        print(json.dumps(jsonable({"transactions": len(ledger.transactions), "issues": issues,
                                   "ok": not errors}), indent=2))
    else:
        for i in issues:
            print(i)
        print("%d transactions, %d accounts, %d error(s), %d warning(s)" % (
            len(ledger.transactions), len(ledger.accounts()), len(errors),
            sum(1 for i in issues if i.severity == "warning")))
    return 1 if errors else 0


def _fmt_inv(inv: Inventory) -> str:
    return ", ".join(fmt_money(n, c) for c, n in sorted(inv.items()))


def cmd_balance(args) -> int:
    ledger = load(args)
    an = analyzer(args, ledger)
    as_of = args.as_of or an.today
    bals = balances(ledger, as_of=as_of)
    roots = None if args.all else ("Assets", "Liabilities")
    rows, data = [], []
    for indent, name, full, inv in account_tree(bals, args.depth, roots):
        rows.append(["  " * indent + name, _fmt_inv(inv)])
        data.append({"account": full, "balance": dict(inv)})
    sheet = an.balance_sheet(as_of)
    text = table(["Account", "Balance"], rows, right=()) if rows else "(no balances)"
    text += "\n\nNet worth on %s: %s" % (as_of, fmt_money(sheet["net_worth"], an.currency))
    if an.missing:
        text += "\n(no exchange rate for %s; excluded)" % ", ".join(sorted(an.missing))
    emit(args, {"as_of": as_of, "accounts": data, "net_worth": sheet["net_worth"], "currency": an.currency}, text)
    return 0


def cmd_register(args) -> int:
    ledger = load(args)
    rows, data, running = [], [], Inventory()
    needle = normalize_text(args.payee) if args.payee else None
    for txn, p in iter_postings(ledger):
        if args.account and not under(p.account, args.account):
            continue
        if args.start and txn.date < args.start or args.end and txn.date > args.end:
            continue
        if needle and needle not in normalize_text(txn.label + " " + txn.narration):
            continue
        running.add(p.currency, p.number)
        rows.append([txn.date.isoformat(), txn.flag, txn.label[:34], p.account, fmt_num(p.number, p.currency),
                     p.currency, fmt_num(running[p.currency], p.currency)])
        data.append({"date": txn.date, "payee": txn.label, "account": p.account, "amount": p.number,
                     "currency": p.currency})
    if args.limit:
        rows, data = rows[-args.limit:], data[-args.limit:]
    emit(args, data, table(["Date", "F", "Payee", "Account", "Amount", "Cur", "Running"], rows, right=(4, 6))
         if rows else "(no matching postings)")
    return 0


def _period(args, an: Analyzer):
    if args.month:
        start = args.month
        return start, add_months(start, 1) - dt.timedelta(days=1)
    start = args.start or month_start(an.today)
    return start, args.end or an.today


def cmd_income(args) -> int:
    an = analyzer(args, load(args))
    start, end = _period(args, an)
    st = an.income_statement(start, end)
    cur = an.currency
    rows = [["Income", ""]] + [["  " + a.replace("Income:", ""), fmt_num(v, cur)] for a, v in st["income"]]
    rows += [["  Total income", fmt_num(st["total_income"], cur)], ["Expenses", ""]]
    rows += [["  " + a.replace("Expenses:", ""), fmt_num(v, cur)] for a, v in st["expenses"]]
    rows += [["  Total expenses", fmt_num(st["total_expenses"], cur)], ["Net", fmt_num(st["net"], cur)]]
    text = "%s to %s (%s)\n%s\nSavings rate: %s" % (start, end, cur, table(["", cur], rows, right=(1,)),
                                                    pct(st["savings_rate"]))
    emit(args, st, text)
    return 0


def cmd_cashflow(args) -> int:
    an = analyzer(args, load(args))
    first = add_months(month_start(an.today), -(args.months - 1))
    data = an.monthly_cashflow(first, an.today)
    cur = an.currency
    rows = [[m["month"].strftime("%Y-%m"), fmt_num(m["income"], cur), fmt_num(m["expenses"], cur),
             fmt_num(m["net"], cur), pct(m["savings_rate"])] for m in data]
    emit(args, data, table(["Month", "Income", "Spending", "Net", "Saved"], rows, right=(1, 2, 3, 4)))
    return 0


def cmd_networth(args) -> int:
    an = analyzer(args, load(args))
    first = add_months(month_start(an.today), -(args.months - 1))
    series = an.net_worth_series(first, an.today)
    cur = an.currency
    rows = [[d.isoformat(), fmt_num(a, cur), fmt_num(l, cur), fmt_num(n, cur)] for d, a, l, n in series]
    emit(args, [{"date": d, "assets": a, "liabilities": l, "net_worth": n} for d, a, l, n in series],
         table(["Date", "Assets", "Liabilities", "Net worth"], rows, right=(1, 2, 3)))
    return 0


def cmd_budget(args) -> int:
    an = analyzer(args, load(args))
    b = an.budgets(args.month)
    cur = an.currency
    if not b["rows"]:
        emit(args, b, "No budgets defined. Add lines like: budget Expenses:Groceries 5000 %s monthly" % cur)
        return 0
    rows = [[r["account"], fmt_num(r["budget"], cur), fmt_num(r["actual"], cur), fmt_num(r["remaining"], cur),
             pct(r["used"]), r["status"]] for r in b["rows"]]
    text = "%s%s\n%s" % (b["month"].strftime("%B %Y"), " (month in progress)" if b["partial"] else "",
                         table(["Category", "Budget", "Spent", "Left", "Used", "Status"], rows, right=(1, 2, 3, 4)))
    if b["unbudgeted"]:
        text += "\n\nSpending with no budget:\n" + "\n".join(
            "  %-30s %s" % (a, fmt_num(v, cur)) for a, v in b["unbudgeted"][:8])
    emit(args, b, text)
    return 1 if args.strict and any(r["status"] == "over" for r in b["rows"]) else 0


def cmd_subs(args) -> int:
    an = analyzer(args, load(args))
    items = an.recurring()
    cur = an.currency
    if not items:
        emit(args, [], "No recurring charges detected (needs at least 3 regular occurrences).")
        return 0
    rows = [[r.label[:28], r.period, r.kind, fmt_num(r.typical, cur), fmt_num(r.annual_cost, cur),
             r.next_date.isoformat(), r.status] for r in items]
    active = sum((r.annual_cost for r in items if r.status == "active"), Decimal(0))
    text = table(["Merchant", "Every", "Kind", "Typical", "Per year", "Next", "Status"], rows, right=(3, 4))
    text += "\n\nActive recurring cost: %s per year (%s per month)" % (
        fmt_money(active, cur), fmt_money(active / 12, cur))
    for r in items:
        if r.price_change:
            old, new, since = r.price_change
            text += "\nPrice change: %s went from %s to %s on %s" % (r.label, fmt_num(old, cur), fmt_num(new, cur), since)
    emit(args, items, text)
    return 0


def cmd_anomalies(args) -> int:
    an = analyzer(args, load(args))
    items = an.anomalies(args.days)
    cur = an.currency
    if not items:
        emit(args, [], "Nothing unusual in the last %d days." % args.days)
        return 0
    rows = [[f.date.isoformat(), f.kind, f.label[:26], fmt_num(f.amount, cur), f.detail] for f in items]
    emit(args, items, table(["Date", "Type", "Merchant", "Amount", "Why"], rows, right=(3,)))
    return 1 if args.fail_on_findings else 0


def cmd_health(args) -> int:
    an = analyzer(args, load(args))
    h = an.health()
    cur = an.currency
    lines = ["Average income / month   %s" % fmt_money(h["avg_income"], cur),
             "Average spending / month %s" % fmt_money(h["avg_expenses"], cur),
             "Savings rate             %s" % pct(h["savings_rate"]),
             "Liquid assets            %s" % fmt_money(h["liquid_assets"], cur),
             "Months of cover          %s" % ("n/a" if h["months_of_cover"] is None else "%.1f" % float(h["months_of_cover"])),
             "Liabilities              %s" % fmt_money(h["liabilities"], cur),
             "Net worth                %s" % fmt_money(h["net_worth"], cur), ""]
    lines += ["- " + n for n in h["notes"]] + ["", "Rules of thumb only, not advice."]
    emit(args, h, "\n".join(lines))
    return 0


def cmd_forecast(args) -> int:
    an = analyzer(args, load(args))
    fc = an.forecast(args.months)
    cur = an.currency
    rows = [[d.strftime("%Y-%m"), fmt_num(v, cur)] for d, v in fc["rows"]]
    text = "Starting liquid assets: %s, average monthly net: %s\n%s\n\n%s" % (
        fmt_money(fc["start"], cur), fmt_money(fc["monthly_net"], cur),
        table(["Month", "Projected liquid assets"], rows, right=(1,)), fc["basis"])
    emit(args, fc, text)
    return 0


def cmd_top(args) -> int:
    an = analyzer(args, load(args))
    start, end = _period(args, an)
    items = an.top_payees(start, end, args.n)
    cur = an.currency
    rows = [[name[:34], str(n), fmt_num(total, cur)] for name, total, n in items]
    emit(args, [{"merchant": a, "total": b, "count": c} for a, b, c in items],
         table(["Merchant", "Count", "Total"], rows, right=(1, 2)) if rows else "(no spending in range)")
    return 0


def _load_rules(path: Optional[str]):
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            rules, errors = parse_rules(fh.read())
    except OSError as e:
        raise CliError("cannot read rules %s: %s" % (path, e.strerror))
    if errors:
        raise CliError("rules file problems:\n  " + "\n  ".join(errors))
    return rules


def cmd_import(args) -> int:
    if not valid_account(args.account):
        raise CliError("invalid account %r" % args.account)
    try:
        with open(args.statement, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise CliError("cannot read %s: %s" % (args.statement, e.strerror))
    profile = None
    if args.profile:
        try:
            with open(args.profile, encoding="utf-8") as fh:
                profile = Profile.from_json(fh.read())
        except (OSError, ValueError, TypeError) as e:
            raise CliError("bad profile %s: %s" % (args.profile, e))
    try:
        profile, rows, skipped = read_statement(data, profile, args.encoding or "")
    except StatementError as e:
        raise CliError(str(e))
    if args.invert:
        profile.invert = True
        for r in rows:
            r.amount = -r.amount
    cur = (args.currency or profile.currency or "").upper()
    ledger = None
    path = ledger_path(args)
    if os.path.exists(path):
        ledger = load(args)
    cur = cur or (ledger.reporting_currency() if ledger else "")
    if not cur:
        raise CliError("no currency known; pass --currency")
    profile.currency = cur
    rules = _load_rules(args.rules)
    if args.invert:  # ids were computed before inversion; recompute from final amounts
        from .importers import _assign_ids
        _assign_ids(rows)
    result = build_transactions(rows, args.account, cur, ledger, rules, assert_balance=args.assert_balance)
    if args.save_profile:
        write_or_replace = args.save_profile
        with open(write_or_replace, "w", encoding="utf-8") as fh:
            fh.write(profile.to_json() + "\n")
    chunks = [format_transaction(t) for t in result.transactions]
    if result.assertion:
        a = result.assertion
        chunks.append("%s balance %s %s %s" % (a.date, a.account, a.number, a.currency))
    text = "\n\n".join(chunks)
    summary = ("%d new, %d duplicate(s) skipped, %d row(s) skipped, %d uncategorised (flagged !); "
               "format %s, decimal %r, encoding %s" % (
                   len(result.transactions), len(result.duplicates), len(skipped) + len(result.skipped),
                   result.uncategorized, profile.date_format, profile.decimal or "auto", profile.encoding))
    if profile.ambiguous_dates:
        summary += "\nWARNING: dates are ambiguous between day-first and month-first; assumed %s. " \
                   "Check, or pass --profile." % profile.date_format
    if args.append:
        if not chunks:
            print("nothing to add. " + summary, file=sys.stderr)
            return 0
        existing = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                existing = fh.read()
        new_text = existing.rstrip("\n") + ("\n\n" if existing.strip() else "") + text + "\n"
        tmp_check = path + ".check"
        with open(tmp_check, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        try:
            before = len(ledger.errors) if ledger else 0
            after = len(parse_file(tmp_check).errors)
        finally:
            os.remove(tmp_check)
        if after > before:
            raise CliError("appending would introduce %d parse error(s); nothing written" % (after - before))
        safe_replace(path, new_text)
        print("appended %d transaction(s) to %s (previous version kept as %s.bak)" % (
            len(result.transactions), path, path), file=sys.stderr)
        print(summary, file=sys.stderr)
    else:
        if args.json:
            print(json.dumps(jsonable({"transactions": result.transactions, "summary": summary,
                                       "duplicates": [r for r, _ in result.duplicates]}), indent=2, ensure_ascii=False))
        else:
            if text:
                print(text)
            print("\n; " + summary.replace("\n", "\n; "), file=sys.stderr)
            print("; preview only. Add --append to write to %s" % path, file=sys.stderr)
    return 0


def cmd_rules(args) -> int:
    if args.rules_cmd == "test":
        rules = _load_rules(args.rules)
        from .rules import categorize
        rule = categorize(rules, args.description, args.amount)
        if rule is None:
            print("no rule matches")
            return 1
        print("%s  (rule on line %d: /%s/)" % (rule.account, rule.line, rule.source))
        return 0
    if args.rules_cmd == "check":
        rules = _load_rules(args.rules)
        print("%d rule(s) OK" % len(rules))
        return 0
    ledger = load(args)
    if args.rules_cmd == "suggest":
        sug = suggest_rules(ledger, args.min_count)
        if not sug:
            print("no confident suggestions yet")
            return 0
        for key, acct, n, agree in sug:
            print("%-48s ; %d entries, %.0f%% agree" % (rule_line(key, acct), n, agree * 100))
        return 0
    rows = uncategorized_summary(ledger)
    if not rows:
        print("nothing is uncategorised")
        return 0
    print(table(["Merchant", "Count", "Total", "Cur"], [[k[:40], str(n), fmt_num(t, c), c] for k, n, t, c in rows],
                right=(1, 2)))
    return 0


def cmd_report(args) -> int:
    an = analyzer(args, load(args))
    html = build_report(an, args.months, args.title)
    if args.output == "-":
        sys.stdout.write(html)
        return 0
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html)
    print("wrote %s (%d KB, self-contained, open it in a browser)" % (args.output, len(html) // 1024))
    return 0


def cmd_loan(args) -> int:
    cur = (args.currency or "").upper()
    months = args.months or int(args.years * 12)
    try:
        sch = schedule(args.principal, args.rate, months, args.extra, args.start, cur)
        data: dict = {"payment": sch.payment, "months": sch.months, "total_interest": sch.total_interest,
                      "total_paid": sch.total_paid}
        lines = ["Monthly payment : %s" % fmt_money(sch.payment, cur),
                 "Payments        : %d (%.1f years)" % (sch.months, sch.months / 12),
                 "Total interest  : %s" % fmt_money(sch.total_interest, cur),
                 "Total paid      : %s" % fmt_money(sch.total_paid, cur)]
        if args.extra > 0:
            cmp_ = compare_extra(args.principal, args.rate, months, args.extra, cur)
            lines.append("With %s extra/month: %d months sooner, %s less interest" % (
                fmt_money(args.extra, cur), cmp_["months_saved"], fmt_money(cmp_["interest_saved"], cur)))
            data["months_saved"], data["interest_saved"] = cmp_["months_saved"], cmp_["interest_saved"]
        if args.schedule:
            rows = [[str(p.number), p.date.isoformat() if p.date else "", fmt_num(p.payment, cur),
                     fmt_num(p.interest, cur), fmt_num(p.principal, cur), fmt_num(p.balance, cur)] for p in sch.rows]
            lines += ["", table(["#", "Date", "Payment", "Interest", "Principal", "Balance"], rows, right=(0, 2, 3, 4, 5))]
            data["schedule"] = sch.rows
    except ValueError as e:
        raise CliError(str(e))
    emit(args, data, "\n".join(lines))
    return 0


def cmd_afford(args) -> int:
    cur = (args.currency or "").upper()
    try:
        p = affordable_principal(args.payment, args.rate, args.months or int(args.years * 12), cur)
    except ValueError as e:
        raise CliError(str(e))
    emit(args, {"principal": p}, "A payment of %s/month at %s%% over %d months supports a loan of %s" % (
        fmt_money(args.payment, cur), args.rate, args.months or int(args.years * 12), fmt_money(p, cur)))
    return 0


def cmd_grow(args) -> int:
    try:
        rows = growth(float(args.initial), float(args.monthly), float(args.rate), args.years, float(args.inflation))
    except ValueError as e:
        raise CliError(str(e))
    table_rows = [[str(r["year"]), "%.2f" % r["contributed"], "%.2f" % r["growth"], "%.2f" % r["balance"],
                   "%.2f" % r["real_balance"]] for r in rows]
    emit(args, rows, table(["Year", "Contributed", "Growth", "Balance", "In today's money"], table_rows,
                           right=(0, 1, 2, 3, 4)) + "\n\nA fixed-return projection, not a forecast.")
    return 0


def cmd_fire(args) -> int:
    try:
        r = years_to_independence(float(args.current), float(args.spending), float(args.saving), float(args.rate),
                                  float(args.inflation), float(args.withdrawal))
    except ValueError as e:
        raise CliError(str(e))
    lines = ["Target portfolio (today's money): %.0f" % r["target"],
             "Real return assumed             : %.2f%%" % (r["real_return"] * 100)]
    lines.append("Years to reach it               : %s" % (r["years"] if r["reached"] else "not within 80 years"))
    lines += ["", r["note"]]
    emit(args, r, "\n".join(lines))
    return 0


def cmd_fmt(args) -> int:
    ledger = load(args)
    if ledger.errors:
        raise CliError("fix the parse errors first (run `check`); refusing to rewrite a ledger with errors")
    text = format_ledger(ledger)
    if args.write:
        path = ledger_path(args)
        if any(os.path.basename(p) != os.path.basename(path) for p in {t.file for t in ledger.transactions if t.file}
               if p):
            raise CliError("this ledger uses include files; `fmt --write` only supports single-file ledgers")
        safe_replace(path, text)
        print("rewrote %s (previous version kept as %s.bak)" % (path, path))
    else:
        sys.stdout.write(text)
    return 0


def _csv_safe(value: str) -> str:
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def cmd_export(args) -> int:
    ledger = load(args)
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["date", "flag", "payee", "narration", "account", "amount", "currency", "tags"])
    for txn, p in iter_postings(ledger):
        w.writerow([txn.date.isoformat(), txn.flag, _csv_safe(txn.payee), _csv_safe(txn.narration),
                    _csv_safe(p.account), str(p.number), p.currency, " ".join(txn.tags)])
    sys.stdout.write(out.getvalue())
    return 0


# ------------------------------------------------------------------ parser

def build_parser() -> argparse.ArgumentParser:
    def common_options(suppress: bool) -> argparse.ArgumentParser:
        # Options work both before and after the command; the copy on the
        # sub-command must not overwrite a value given before it.
        d = (lambda v: argparse.SUPPRESS) if suppress else (lambda v: v)
        c = argparse.ArgumentParser(add_help=False)
        c.add_argument("-f", "--file", default=d(None),
                       help="ledger file (default: $POCKETLEDGER_FILE or ./main.ledger)")
        c.add_argument("--currency", default=d(None), help="reporting currency (default: ledger option or most used)")
        c.add_argument("--today", type=ymd, default=d(None), help="treat this date as today (YYYY-MM-DD)")
        c.add_argument("--json", action="store_true", default=d(False), help="machine-readable output")
        return c

    common = common_options(True)

    p = argparse.ArgumentParser(prog="pocketledger", parents=[common_options(False)],
                                description="Private, local, dependency-free personal finance ledger. " + DISCLAIMER)
    p.add_argument("--version", action="version", version="pocketledger " + __version__)
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name, fn, help_, **kw):
        sp = sub.add_parser(name, parents=[common], help=help_, description=help_)
        sp.set_defaults(fn=fn)
        return sp

    s = add("init", cmd_init, "create a starter ledger and rules file")
    s.add_argument("dir", nargs="?", default=".")
    s = add("demo", cmd_demo, "write synthetic example data to try everything")
    s.add_argument("dir", nargs="?", default="pocketledger-demo")
    add("check", cmd_check, "validate the ledger (balance, accounts, assertions)")
    s = add("balance", cmd_balance, "account balances and net worth")
    s.add_argument("--as-of", type=ymd)
    s.add_argument("--depth", type=int, default=0, help="limit account depth")
    s.add_argument("--all", action="store_true", help="include Income, Expenses and Equity")
    s = add("register", cmd_register, "list postings with a running balance")
    s.add_argument("account", nargs="?", help="account or prefix, e.g. Expenses:Food")
    s.add_argument("--from", dest="start", type=ymd)
    s.add_argument("--to", dest="end", type=ymd)
    s.add_argument("--payee", help="text to look for in payee/narration")
    s.add_argument("--limit", type=int, default=0, help="show only the last N rows")
    for name, fn, h in (("income", cmd_income, "income statement for a period"),
                        ("top", cmd_top, "top merchants by spending")):
        s = add(name, fn, h)
        s.add_argument("--month", type=ym, help="YYYY-MM")
        s.add_argument("--from", dest="start", type=ymd)
        s.add_argument("--to", dest="end", type=ymd)
        if name == "top":
            s.add_argument("-n", type=int, default=10)
    s = add("cashflow", cmd_cashflow, "income, spending and savings rate by month")
    s.add_argument("--months", type=int, default=12)
    s = add("networth", cmd_networth, "net worth at each month end")
    s.add_argument("--months", type=int, default=12)
    s = add("budget", cmd_budget, "budgets versus actual spending")
    s.add_argument("--month", type=ym)
    s.add_argument("--strict", action="store_true", help="exit 1 when any budget is exceeded")
    add("subs", cmd_subs, "recurring charges: subscriptions and regular bills")
    s = add("anomalies", cmd_anomalies, "unusual amounts, duplicate charges, price increases")
    s.add_argument("--days", type=int, default=180)
    s.add_argument("--fail-on-findings", action="store_true")
    add("health", cmd_health, "savings rate, emergency-fund cover, debt ratios")
    s = add("forecast", cmd_forecast, "project liquid assets from recent months")
    s.add_argument("--months", type=int, default=6)
    s = add("import", cmd_import, "import a bank CSV (preview by default)")
    s.add_argument("statement")
    s.add_argument("--account", required=True, help="the account the statement belongs to")
    s.add_argument("--rules")
    s.add_argument("--profile", help="saved column profile (JSON)")
    s.add_argument("--save-profile", help="write the detected profile here")
    s.add_argument("--encoding")
    s.add_argument("--invert", action="store_true", help="flip signs (credit card statements)")
    s.add_argument("--assert-balance", action="store_true", help="add a balance assertion from the statement")
    s.add_argument("--append", action="store_true", help="write to the ledger (keeps a .bak copy)")
    s = add("rules", cmd_rules, "work with categorisation rules")
    s.add_argument("rules_cmd", choices=["suggest", "uncategorized", "test", "check"])
    s.add_argument("description", nargs="?", default="", help="for `test`: the bank description")
    s.add_argument("--rules", help="rules file (for test/check)")
    s.add_argument("--amount", type=dec, help="for `test`: the amount")
    s.add_argument("--min-count", type=int, default=2)
    s = add("report", cmd_report, "write a self-contained HTML report")
    s.add_argument("-o", "--output", default="report.html")
    s.add_argument("--months", type=int, default=12)
    s.add_argument("--title", default="Personal finance report")
    s = add("loan", cmd_loan, "loan payment, schedule and the effect of extra payments")
    s.add_argument("--principal", type=dec, required=True)
    s.add_argument("--rate", type=dec, required=True, help="annual rate in percent")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--years", type=float)
    g.add_argument("--months", type=int)
    s.add_argument("--extra", type=dec, default=Decimal(0))
    s.add_argument("--start", type=ymd)
    s.add_argument("--schedule", action="store_true")
    s = add("afford", cmd_afford, "how large a loan a monthly payment supports")
    s.add_argument("--payment", type=dec, required=True)
    s.add_argument("--rate", type=dec, required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--years", type=float)
    g.add_argument("--months", type=int)
    s = add("grow", cmd_grow, "compound growth with monthly contributions")
    s.add_argument("--initial", type=dec, default=Decimal(0))
    s.add_argument("--monthly", type=dec, required=True)
    s.add_argument("--rate", type=dec, required=True, help="annual return in percent")
    s.add_argument("--years", type=int, required=True)
    s.add_argument("--inflation", type=dec, default=Decimal(0))
    s = add("fire", cmd_fire, "years until savings could cover your spending")
    s.add_argument("--current", type=dec, required=True)
    s.add_argument("--spending", type=dec, required=True, help="annual spending")
    s.add_argument("--saving", type=dec, required=True, help="annual saving")
    s.add_argument("--rate", type=dec, required=True, help="annual nominal return in percent")
    s.add_argument("--inflation", type=dec, default=Decimal(2))
    s.add_argument("--withdrawal", type=dec, default=Decimal(4), help="withdrawal rate in percent")
    s = add("fmt", cmd_fmt, "print the ledger in canonical form")
    s.add_argument("--write", action="store_true", help="rewrite the file in place (keeps .bak)")
    add("export", cmd_export, "export every posting as CSV")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except CliError as e:
        print("pocketledger: %s" % e, file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
