"""Slippage and fee statistics from a fills CSV (standard library only)."""
import csv
import math
import random

BUY = {"buy", "b", "long", "1", "+1"}
SELL = {"sell", "s", "short", "-1"}
ALIASES = {
    "side": ("side", "action", "direction"),
    "qty": ("qty", "quantity", "size", "amount"),
    "price": ("price", "fill_price", "fill", "avg_price"),
    "ref": ("ref_price", "ref", "expected", "expected_price", "decision_price", "arrival", "arrival_price", "mid"),
    "fee": ("fee", "fees", "commission"),
    "symbol": ("symbol", "ticker", "instrument", "pair"),
}


def _find(header, names):
    low = {h.strip().lower(): h for h in header}
    for n in names:
        if n in low:
            return low[n]
    return None


def _num(raw, where):
    try:
        v = float((raw or "").strip())
    except ValueError:
        raise ValueError("%s: %r is not a number" % (where, raw))
    if not math.isfinite(v):
        raise ValueError("%s: non-finite value" % where)
    return v


def load(path):
    """Return a list of fills: dicts with sign, qty, price, ref, fee, symbol, slip_bps, fee_bps, cost_bps, notional."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        header = reader.fieldnames or []
        rows = list(reader)
    cols = {k: _find(header, v) for k, v in ALIASES.items()}
    missing = [k for k in ("side", "qty", "price", "ref") if cols[k] is None]
    if missing:
        raise ValueError("%s: missing column(s) for %s (columns: %s)" % (path, ", ".join(missing), ", ".join(header)))
    if not rows:
        raise ValueError("%s: no data rows" % path)
    fills = []
    for i, row in enumerate(rows, 2):
        side = (row[cols["side"]] or "").strip().lower()
        if side in BUY:
            sign = 1
        elif side in SELL:
            sign = -1
        else:
            raise ValueError("%s line %d: side %r is not buy or sell" % (path, i, row[cols["side"]]))
        qty = _num(row[cols["qty"]], "%s line %d qty" % (path, i))
        price = _num(row[cols["price"]], "%s line %d price" % (path, i))
        ref = _num(row[cols["ref"]], "%s line %d ref price" % (path, i))
        if qty <= 0 or price <= 0 or ref <= 0:
            raise ValueError("%s line %d: qty, price and reference price must be positive" % (path, i))
        fee = 0.0
        if cols["fee"]:
            fee = _num(row[cols["fee"]], "%s line %d fee" % (path, i))
            if fee < 0:
                raise ValueError("%s line %d: fee must be >= 0 (give it as a positive cost)" % (path, i))
        slip = sign * (price - ref) / ref * 1e4
        fee_bps = fee / (qty * price) * 1e4
        fills.append({"sign": sign, "qty": qty, "price": price, "ref": ref, "fee": fee,
                      "symbol": (row[cols["symbol"]] or "").strip() if cols["symbol"] else "",
                      "slip_bps": slip, "fee_bps": fee_bps, "cost_bps": slip + fee_bps, "notional": qty * price,
                      "has_fee": cols["fee"] is not None})
    return fills


def mean(x):
    return sum(x) / len(x)


def stdev(x):
    if len(x) < 2:
        return 0.0
    m = mean(x)
    return math.sqrt(sum((v - m) ** 2 for v in x) / (len(x) - 1))


def percentile(sorted_vals, q):
    k = (len(sorted_vals) - 1) * q
    lo = int(math.floor(k))
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def describe(values):
    s = sorted(values)
    return {"n": len(s), "mean": mean(s), "median": percentile(s, 0.5), "p90": percentile(s, 0.9),
            "p95": percentile(s, 0.95), "stdev": stdev(s)}


def bootstrap_ci(values, n_boot=2000, seed=1, level=0.95):
    rng = random.Random(seed)
    n = len(values)
    means = sorted(mean([values[rng.randrange(n)] for _ in range(n)]) for _ in range(n_boot))
    a = (1 - level) / 2
    return percentile(means, a), percentile(means, 1 - a)


def size_buckets(fills, min_n=30):
    """Mean all-in cost by notional tercile; flags size dependence when top and bottom differ by > 2 standard errors."""
    if len(fills) < min_n:
        return None
    order = sorted(fills, key=lambda f: f["notional"])
    k = len(order) // 3
    groups = [order[:k], order[k:len(order) - k], order[len(order) - k:]]
    out = []
    for name, g in zip(("small", "medium", "large"), groups):
        c = [f["cost_bps"] for f in g]
        out.append({"bucket": name, "n": len(g), "max_notional": g[-1]["notional"], "mean_cost_bps": mean(c), "se": stdev(c) / math.sqrt(len(c))})
    diff = out[2]["mean_cost_bps"] - out[0]["mean_cost_bps"]
    se = math.sqrt(out[0]["se"] ** 2 + out[2]["se"] ** 2)
    return {"buckets": out, "size_dependent": se > 0 and diff > 2 * se, "diff_bps": diff}


def group_by(fills, key):
    groups = {}
    for f in fills:
        groups.setdefault(key(f), []).append(f["cost_bps"])
    return {k: {"n": len(v), "mean_cost_bps": mean(v)} for k, v in groups.items()}


def analyse(fills, assumed_bps=None, seed=1, n_boot=2000):
    cost = [f["cost_bps"] for f in fills]
    res = {
        "fills": len(fills),
        "slippage_bps": describe([f["slip_bps"] for f in fills]),
        "fee_bps_mean": mean([f["fee_bps"] for f in fills]),
        "fees_included": fills[0]["has_fee"],
        "all_in_bps": describe(cost),
        "notional_weighted_cost_bps": sum(f["cost_bps"] * f["notional"] for f in fills) / sum(f["notional"] for f in fills),
        "price_improved_share": sum(1 for f in fills if f["slip_bps"] < 0) / len(fills),
        "by_side": group_by(fills, lambda f: "buy" if f["sign"] > 0 else "sell"),
        "size": size_buckets(fills),
    }
    if any(f["symbol"] for f in fills):
        res["by_symbol"] = group_by(fills, lambda f: f["symbol"] or "(none)")
    if len(fills) >= 2:
        lo, hi = bootstrap_ci(cost, n_boot, seed)
    else:
        lo = hi = cost[0]
    res["ci95_bps"] = [lo, hi]
    res["suggested_cost_bps"] = max(0.0, res["all_in_bps"]["mean"])
    res["assumed_bps"] = assumed_bps
    if assumed_bps is not None:
        if assumed_bps < lo:
            v = "optimistic"
        elif assumed_bps > hi:
            v = "conservative"
        else:
            v = "consistent"
        res["verdict"] = v
    return res
