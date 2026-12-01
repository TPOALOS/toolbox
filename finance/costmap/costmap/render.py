"""Text, HTML and JSON renderers."""
import html
import json
import math


def _cell(v):
    return "   n/a" if v is None else "%6.2f" % v


def _be(v):
    if v is None:
        return "n/a"
    return "never" if math.isinf(v) else "%.1f" % v


def _ansi(v):
    if v is None:
        return ""
    if v <= -0.5:
        return "\033[41m"
    if v < 0:
        return "\033[31m"
    if v < 0.5:
        return "\033[33m"
    return "\033[32m"


def text(grid, color=False):
    cols = grid["columns"]
    lines = []
    head = "%-12s" % "cost (bps)" + "".join("%9s" % c for c in cols)
    lines.append(head)
    lines.append("%-12s" % "periods" + "".join("%9d" % n for n in grid["counts"]))
    lines.append("-" * len(head))
    for cost, row in grid["rows"]:
        parts = []
        for v in row:
            s = "%9s" % _cell(v).strip()
            parts.append(_ansi(v) + s + "\033[0m" if color and v is not None else s)
        lines.append("%-12s" % ("%g" % cost) + "".join(parts))
    lines.append("-" * len(head))
    lines.append("%-12s" % "breakeven" + "".join("%9s" % _be(b) for b in grid["breakeven"]))
    lines.append("")
    lines.append("Cells are annualised net Sharpe. 'breakeven' is the cost (bps per unit of turnover) at which mean net return reaches zero.")
    return "\n".join(lines)


def _bg(v):
    if v is None:
        return "#eeeeee"
    x = max(-2.0, min(2.0, v)) / 2.0
    if x >= 0:
        return "rgb(%d,%d,%d)" % (255 - int(x * 120), 255 - int(x * 40), 255 - int(x * 120))
    x = -x
    return "rgb(%d,%d,%d)" % (255 - int(x * 20), 255 - int(x * 120), 255 - int(x * 120))


def page(grid, title="costmap"):
    cols = grid["columns"]
    h = ["<!doctype html><meta charset='utf-8'><title>%s</title>" % html.escape(title),
         "<style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse}td,th{padding:6px 12px;text-align:right;border:1px solid #ccc}"
         "th:first-child,td:first-child{text-align:left}</style>",
         "<h2>%s</h2><p>Annualised net Sharpe by cost and regime.</p><table><tr><th>cost (bps)</th>" % html.escape(title)]
    h.append("".join("<th>%s</th>" % html.escape(c) for c in cols) + "</tr>")
    h.append("<tr><th>periods</th>" + "".join("<td>%d</td>" % n for n in grid["counts"]) + "</tr>")
    for cost, row in grid["rows"]:
        h.append("<tr><td>%g</td>" % cost + "".join(
            "<td style='background:%s'>%s</td>" % (_bg(v), "n/a" if v is None else "%.2f" % v) for v in row) + "</tr>")
    h.append("<tr><th>breakeven bps</th>" + "".join("<td>%s</td>" % _be(b) for b in grid["breakeven"]) + "</tr></table>")
    h.append("<p>Research tool, not financial advice.</p>")
    return "".join(h)


def as_json(grid):
    out = {"columns": grid["columns"], "counts": grid["counts"],
           "breakeven_bps": [None if b is None else (None if math.isinf(b) else b) for b in grid["breakeven"]],
           "breakeven_never": [b is not None and math.isinf(b) for b in grid["breakeven"]],
           "rows": [{"cost_bps": c, "sharpe": r} for c, r in grid["rows"]]}
    return json.dumps(out, indent=2)
