"""Self-contained HTML report: inline SVG charts, no scripts, no network."""

from __future__ import annotations

import datetime as dt
import math
from decimal import Decimal
from html import escape
from typing import List, Optional, Sequence, Tuple

from .engine import add_months, month_start
from .money import fmt_num
from .reports import Analyzer

CSS = """
:root{--bg:#fafaf7;--fg:#1b1d1f;--muted:#666b70;--card:#ffffff;--line:#dcdcd4;--green:#2f7d57;--red:#b5483a;--blue:#2d5f9a;--amber:#a56a12}
@media (prefers-color-scheme:dark){:root{--bg:#161718;--fg:#e8e8e3;--muted:#9aa0a6;--card:#202224;--line:#33363a;--green:#5fbf8f;--red:#e07a6a;--blue:#7aa7e0;--amber:#e0b05a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}h1{font-size:24px;margin:0}h2{font-size:17px;margin:32px 0 10px}
.sub{color:var(--muted);margin:4px 0 20px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card b{display:block;font-size:20px}
.card span{color:var(--muted);font-size:13px}.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.pos{color:var(--green)}.neg{color:var(--red)}.warn{color:var(--amber)}svg{width:100%;height:auto;display:block}
svg text{fill:var(--muted);font-size:11px}.grid{stroke:var(--line);stroke-width:1}.inc{fill:var(--green)}.exp{fill:var(--red)}
.line{fill:none;stroke:var(--blue);stroke-width:2}.area{fill:var(--blue);opacity:.12}.hb{fill:var(--blue)}
.bar{background:var(--line);border-radius:4px;height:8px;min-width:90px}.bar i{display:block;height:8px;border-radius:4px;background:var(--green)}
.bar i.over{background:var(--red)}.bar i.risk{background:var(--amber)}.legend{color:var(--muted);font-size:12px;margin:6px 2px 0}
.legend b{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 4px 0 10px}.foot{color:var(--muted);font-size:12px;margin-top:36px}
@media print{body{background:#fff}.card,.panel{break-inside:avoid}}
"""


def _nice_max(v: float) -> float:
    if v <= 0:
        return 1.0
    exp = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * exp:
            return m * exp
    return 10 * exp


def _short(v: float) -> str:
    a = abs(v)
    if a >= 1e6:
        return "%.1fM" % (v / 1e6)
    if a >= 1e3:
        return "%.0fk" % (v / 1e3) if a >= 1e4 else "%.1fk" % (v / 1e3)
    return "%.0f" % v


def bar_chart(labels: Sequence[str], inc: Sequence[float], exp: Sequence[float], title: str) -> str:
    w, h, pl, pb, pt = 720, 250, 46, 26, 10
    top = _nice_max(max(list(inc) + list(exp) + [0]))
    n = max(len(labels), 1)
    slot = (w - pl - 8) / n
    bw = max(2.0, slot * 0.36)
    out = ['<svg viewBox="0 0 %d %d" role="img" aria-label="%s">' % (w, h, escape(title, True))]
    for i in range(5):
        y = pt + (h - pb - pt) * i / 4
        out.append('<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>' % (pl, w, y, y))
        out.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>' % (pl - 6, y + 4, _short(top * (4 - i) / 4)))
    for i, label in enumerate(labels):
        x0 = pl + slot * i + slot / 2
        for val, cls, off in ((inc[i], "inc", -bw), (exp[i], "exp", 0)):
            bh = (h - pb - pt) * max(val, 0) / top
            out.append('<rect class="%s" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2"><title>%s: %s</title></rect>'
                       % (cls, x0 + off, h - pb - bh, bw, bh, escape(label), escape(fmt_num(Decimal(str(round(val, 2)))))))
        if n <= 14 or i % 2 == 0:
            out.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>' % (x0, h - 8, escape(label)))
    out.append("</svg>")
    return "".join(out)


def line_chart(points: Sequence[Tuple[str, float]], title: str) -> str:
    w, h, pl, pb, pt = 720, 230, 52, 26, 12
    if not points:
        return ""
    vals = [v for _, v in points]
    lo, hi = min(vals + [0]), max(vals + [0])
    span = (hi - lo) or 1.0
    top, bottom = hi + span * 0.05, lo - (span * 0.05 if lo < 0 else 0)

    def y(v: float) -> float:
        return pt + (h - pb - pt) * (top - v) / (top - bottom)

    n = len(points)
    xs = [pl + (w - pl - 12) * (i / (n - 1) if n > 1 else 0.5) for i in range(n)]
    out = ['<svg viewBox="0 0 %d %d" role="img" aria-label="%s">' % (w, h, escape(title, True))]
    for i in range(5):
        v = bottom + (top - bottom) * i / 4
        out.append('<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>' % (pl, w, y(v), y(v)))
        out.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>' % (pl - 6, y(v) + 4, _short(v)))
    path = " ".join("%.1f,%.1f" % (x, y(v)) for x, (_, v) in zip(xs, points))
    out.append('<polygon class="area" points="%.1f,%.1f %s %.1f,%.1f"/>' % (xs[0], y(0), path, xs[-1], y(0)))
    out.append('<polyline class="line" points="%s"/>' % path)
    for x, (label, v) in zip(xs, points):
        out.append('<circle cx="%.1f" cy="%.1f" r="3" fill="var(--blue)"><title>%s: %s</title></circle>'
                   % (x, y(v), escape(label), escape(fmt_num(Decimal(str(round(v, 2)))))))
    step = max(1, n // 8)
    for i in range(0, n, step):
        out.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>' % (xs[i], h - 8, escape(points[i][0])))
    out.append("</svg>")
    return "".join(out)


def hbars(items: Sequence[Tuple[str, float]], title: str) -> str:
    if not items:
        return ""
    row, w, label_w = 26, 720, 190
    top = max(v for _, v in items) or 1.0
    h = row * len(items) + 8
    out = ['<svg viewBox="0 0 %d %d" role="img" aria-label="%s">' % (w, h, escape(title, True))]
    for i, (label, v) in enumerate(items):
        y = 4 + row * i
        bw = (w - label_w - 90) * v / top
        out.append('<text x="%d" y="%d" text-anchor="end">%s</text>' % (label_w - 8, y + 15, escape(label[:28])))
        out.append('<rect class="hb" x="%d" y="%d" width="%.1f" height="16" rx="3"><title>%s</title></rect>'
                   % (label_w, y + 3, max(bw, 1), escape("%s: %s" % (label, fmt_num(Decimal(str(round(v, 2))))))))
        out.append('<text x="%.1f" y="%d">%s</text>' % (label_w + bw + 6, y + 15, _short(v)))
    out.append("</svg>")
    return "".join(out)


def _cls(n: Decimal) -> str:
    return "pos" if n > 0 else "neg" if n < 0 else ""


def _table(headers: Sequence[Tuple[str, bool]], rows: Sequence[Sequence[str]]) -> str:
    head = "".join('<th class="n">%s</th>' % escape(h) if num else "<th>%s</th>" % escape(h) for h, num in headers)
    body = ""
    for r in rows:
        body += "<tr>%s</tr>" % "".join(
            '<td class="n">%s</td>' % c if headers[i][1] else "<td>%s</td>" % c for i, c in enumerate(r))
    return "<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (head, body)


def build_report(an: Analyzer, months: int = 12, title: str = "Personal finance report") -> str:
    cur = an.currency
    today = an.today
    first = add_months(month_start(today), -(months - 1))
    cash = an.monthly_cashflow(first, today)
    nw = an.net_worth_series(add_months(month_start(today), -(months * 2 - 1)), today)
    sheet = an.balance_sheet(today)
    health = an.health()
    budgets = an.budgets(today)
    recurring = an.recurring()
    findings = an.anomalies()
    forecast = an.forecast(6)
    stmt = an.income_statement(add_months(month_start(today), -2), today)
    f = lambda d: escape(fmt_num(d, cur))
    sr = health["savings_rate"]

    parts: List[str] = []
    parts.append("<h1>%s</h1><p class=\"sub\">As of %s &middot; reporting currency %s &middot; generated locally, "
                 "nothing leaves your machine</p>" % (escape(title), today.isoformat(), escape(cur)))
    cards = [("Net worth", f(sheet["net_worth"]), _cls(sheet["net_worth"])),
             ("Assets", f(sheet["total_assets"]), ""), ("Liabilities", f(sheet["total_liabilities"]), ""),
             ("Savings rate (3-mo avg)", "n/a" if sr is None else "%.0f%%" % (float(sr) * 100),
              "" if sr is None else _cls(sr)),
             ("Months of spending in liquid assets",
              "n/a" if health["months_of_cover"] is None else "%.1f" % float(health["months_of_cover"]), "")]
    parts.append('<div class="cards">%s</div>' % "".join(
        '<div class="card"><span>%s</span><b class="%s">%s</b></div>' % (escape(a), c, b) for a, b, c in cards))

    labels = [m["month"].strftime("%b %y") for m in cash]
    parts.append("<h2>Income and spending by month</h2><div class=\"panel\">%s<div class=\"legend\"><b class=\"inc\" "
                 "style=\"background:var(--green)\"></b>income<b style=\"background:var(--red)\"></b>spending</div></div>"
                 % bar_chart(labels, [float(m["income"]) for m in cash], [float(m["expenses"]) for m in cash],
                             "Income and spending by month"))
    parts.append("<h2>Net worth</h2><div class=\"panel\">%s</div>" % line_chart(
        [(d.strftime("%b %y"), float(v)) for d, _, _, v in nw], "Net worth over time"))
    top = stmt["expenses"][:10]
    parts.append("<h2>Where the money went (last 3 months)</h2><div class=\"panel\">%s</div>" % hbars(
        [(a.replace("Expenses:", ""), float(v)) for a, v in top], "Spending by category"))

    if budgets["rows"]:
        rows = []
        for r in budgets["rows"]:
            used = float(r["used"] or 0)
            cls = "over" if r["status"] == "over" else "risk" if r["status"] != "ok" else ""
            rows.append([escape(r["account"].replace("Expenses:", "")), f(r["budget"]), f(r["actual"]),
                         '<div class="bar"><i class="%s" style="width:%d%%"></i></div>' % (cls, min(100, int(used * 100))),
                         '<span class="%s">%s</span>' % ("neg" if cls == "over" else "warn" if cls else "",
                                                          escape(r["status"]))])
        parts.append("<h2>Budgets, %s</h2><div class=\"panel\">%s</div>" % (
            escape(budgets["month"].strftime("%B %Y")),
            _table([("Category", False), ("Budget", True), ("Spent", True), ("Used", False), ("Status", False)], rows)))
    if recurring:
        rows = [[escape(r.label), escape(r.period), escape(r.kind), f(r.typical), f(r.annual_cost),
                 escape(r.next_date.isoformat()), escape(r.status)] for r in recurring]
        parts.append("<h2>Recurring charges</h2><div class=\"panel\">%s</div>" % _table(
            [("Merchant", False), ("Every", False), ("Kind", False), ("Typical", True), ("Per year", True),
             ("Next", False), ("Status", False)], rows))
    if findings:
        rows = [[escape(x.date.isoformat()), escape(x.kind), escape(x.label), f(x.amount), escape(x.detail)]
                for x in findings[:15]]
        parts.append("<h2>Worth a look</h2><div class=\"panel\">%s</div>" % _table(
            [("Date", False), ("Type", False), ("Merchant", False), ("Amount", True), ("Why", False)], rows))
    rows = [[escape(d.strftime("%b %Y")), f(v)] for d, v in forecast["rows"]]
    parts.append("<h2>Liquid balance if the last months repeat</h2><div class=\"panel\">%s<p class=\"legend\">%s. "
                 "Average monthly net: %s.</p></div>" % (
                     _table([("Month", False), ("Projected liquid assets", True)], rows), escape(forecast["basis"]),
                     f(forecast["monthly_net"])))
    if health["notes"]:
        parts.append("<h2>Notes</h2><div class=\"panel\"><ul>%s</ul></div>" % "".join(
            "<li>%s</li>" % escape(n) for n in health["notes"]))
    if an.missing:
        parts.append("<p class=\"foot\">No exchange rate found for: %s. Those amounts are excluded. Add "
                     "<code>price</code> lines to include them.</p>" % escape(", ".join(sorted(an.missing))))
    parts.append("<p class=\"foot\">Rules of thumb shown here are not advice. pocketledger is a bookkeeping aid, "
                 "not tax, legal or investment advice.</p>")
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; "
            "img-src data:\"><title>%s</title><style>%s</style></head><body><main>%s</main></body></html>"
            % (escape(title), CSS, "".join(parts)))
