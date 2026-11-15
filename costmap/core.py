"""Regime labelling and the cost x regime Sharpe grid (standard library only)."""
import bisect
import csv
import math

MIN_N = 20  # observations needed in a cell before a Sharpe is shown
DEFAULT_COSTS = (0.0, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0)


def _num(raw, where):
    try:
        v = float((raw or "").strip().rstrip("%"))
    except ValueError:
        raise ValueError("%s: %r is not a number" % (where, raw))
    if not math.isfinite(v):
        raise ValueError("%s: non-finite value" % where)
    return v


def load(path, ret_col, turnover_col, regime_col=None, vol_col=None):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        header = reader.fieldnames or []
        rows = list(reader)
    if not rows:
        raise ValueError("%s: no data rows" % path)
    for name in (ret_col, turnover_col, regime_col, vol_col):
        if name and name not in header:
            raise ValueError("%s: column %r not found (columns: %s)" % (path, name, ", ".join(header)))
    ret, turn, regime, vol = [], [], [], []
    for i, row in enumerate(rows, 2):
        ret.append(_num(row[ret_col], "%s line %d column %s" % (path, i, ret_col)))
        t = _num(row[turnover_col], "%s line %d column %s" % (path, i, turnover_col))
        if t < 0:
            raise ValueError("%s line %d: turnover must be >= 0" % (path, i))
        turn.append(t)
        if regime_col:
            label = (row[regime_col] or "").strip()
            regime.append(label or None)
        if vol_col:
            vol.append(_num(row[vol_col], "%s line %d column %s" % (path, i, vol_col)))
    return {"ret": ret, "turnover": turn, "regime": regime or None, "vol_series": vol or None}


def vol_regimes(market_returns, window=20, min_history=30):
    """Label each period low/mid/high volatility using ONLY information available before it.

    Volatility at t is the stdev of the `window` returns ending at t-1. It is ranked against all earlier volatility readings
    (expanding terciles), so no future data leaks into a label. Periods without enough history get None.
    """
    labels = [None] * len(market_returns)
    past = []  # sorted earlier vol readings
    for t in range(window, len(market_returns)):
        w = market_returns[t - window:t]
        m = sum(w) / window
        v = math.sqrt(sum((x - m) ** 2 for x in w) / (window - 1))
        if len(past) >= min_history:
            r = bisect.bisect_left(past, v) / len(past)
            labels[t] = "low" if r < 1 / 3 else ("high" if r >= 2 / 3 else "mid")
        bisect.insort(past, v)
    return labels


def _sharpe(x, ppy):
    n = len(x)
    if n < 2:
        return None
    m = sum(x) / n
    sd = math.sqrt(sum((v - m) ** 2 for v in x) / (n - 1))
    if sd < 1e-15:
        return 0.0
    return m / sd * math.sqrt(ppy)


def build_grid(ret, turn, labels, costs, ppy, min_n=MIN_N):
    """Return {columns, counts, rows: [(cost, [sharpe|None ...])], breakeven: [bps|None ...]}.

    Columns are the regimes (sorted) plus 'all'. Periods with a None label are excluded from regime columns but kept in 'all'.
    A regime column's Sharpe is computed from its own periods only and annualised with ppy, so it is a conditional figure.
    """
    names = sorted({l for l in labels if l is not None}) if labels else []
    columns = names + ["all"]
    index = {c: [i for i, l in enumerate(labels) if l == c] for c in names} if labels else {}
    index["all"] = list(range(len(ret)))
    counts = [len(index[c]) for c in columns]

    rows = []
    for cost in costs:
        c = cost / 1e4
        row = []
        for col in columns:
            idx = index[col]
            if len(idx) < min_n:
                row.append(None)
            else:
                row.append(_sharpe([ret[i] - turn[i] * c for i in idx], ppy))
        rows.append((cost, row))

    breakeven = []
    for col in columns:
        idx = index[col]
        if len(idx) < min_n:
            breakeven.append(None)
            continue
        mr = sum(ret[i] for i in idx) / len(idx)
        mt = sum(turn[i] for i in idx) / len(idx)
        if mt <= 1e-15:
            breakeven.append(float("inf") if mr > 0 else 0.0)
        else:
            breakeven.append(max(0.0, mr / mt * 1e4))
    return {"columns": columns, "counts": counts, "rows": rows, "breakeven": breakeven}
