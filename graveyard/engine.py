"""Simulation, backtest and null-distribution statistics."""
import csv
import math
import random

from . import strategies

PPY = 252


def simulate(days, mu, sigma, rng, start=100.0):
    """Geometric random walk: daily log-returns ~ N(mu - sigma^2/2, sigma^2). mu is the annual-free daily simple drift."""
    p = [start]
    drift = mu - 0.5 * sigma * sigma
    for _ in range(days):
        p.append(p[-1] * math.exp(rng.gauss(drift, sigma)))
    return p


def backtest(prices, pos, cost_bps):
    """Net daily returns and total turnover. Position pos[t-1] earns the return from t-1 to t."""
    c = cost_bps / 1e4
    rets = []
    turnover = 0.0
    prev = 0
    for t in range(1, len(prices)):
        cur = pos[t - 1]
        step = abs(cur - prev)
        turnover += step
        rets.append(cur * (prices[t] / prices[t - 1] - 1.0) - c * step)
        prev = cur
    return rets, turnover


def sharpe_t(rets):
    """(annualised Sharpe, t-stat of the mean). Flat series give (0, 0)."""
    n = len(rets)
    if n < 2:
        return 0.0, 0.0
    m = sum(rets) / n
    sd = math.sqrt(sum((r - m) ** 2 for r in rets) / (n - 1))
    if sd < 1e-15:
        return 0.0, 0.0
    return m / sd * math.sqrt(PPY), m / sd * math.sqrt(n)


def evaluate(prices, cost_bps, names=None):
    out = {}
    for name in names or strategies.REGISTRY:
        fn = strategies.REGISTRY[name][0]
        gross, turn = backtest(prices, fn(prices), 0.0)
        net, _ = backtest(prices, fn(prices), cost_bps)
        gs, gt = sharpe_t(gross)
        ns, nt = sharpe_t(net)
        years = (len(prices) - 1) / PPY
        out[name] = {"gross_sharpe": gs, "gross_t": gt, "net_sharpe": ns, "net_t": nt, "turnover_per_year": turn / years}
    return out


def percentile(sorted_vals, q):
    if not sorted_vals:
        raise ValueError("no values")
    k = (len(sorted_vals) - 1) * q
    lo = int(math.floor(k))
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def null_run(paths, days, mu, sigma, cost_bps, seed, names=None):
    """Run every strategy on `paths` independent random walks. Returns {name: [per-path result dicts]}."""
    res = {}
    for i in range(paths):
        rng = random.Random("%s:%d" % (seed, i))
        prices = simulate(days, mu, sigma, rng)
        for name, r in evaluate(prices, cost_bps, names).items():
            res.setdefault(name, []).append(r)
    return res


def summarise(res):
    rows = []
    for name, items in res.items():
        g = sorted(r["gross_sharpe"] for r in items)
        n = sorted(r["net_sharpe"] for r in items)
        k = len(items)
        rows.append({
            "name": name, "paths": k,
            "gross_median": percentile(g, 0.5), "gross_p5": percentile(g, 0.05), "gross_p95": percentile(g, 0.95),
            "gross_best": g[-1],
            "net_median": percentile(n, 0.5), "net_best": n[-1],
            "false_positive_gross": sum(1 for r in items if r["gross_t"] > 1.96) / k,
            "false_positive_net": sum(1 for r in items if r["net_t"] > 1.96) / k,
            "turnover_per_year": sum(r["turnover_per_year"] for r in items) / k,
        })
    return rows


def load_prices(path, col):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        header = reader.fieldnames or []
        if col not in header:
            raise ValueError("%s: column %r not found (columns: %s)" % (path, col, ", ".join(header)))
        prices = []
        for i, row in enumerate(reader, 2):
            try:
                v = float((row[col] or "").strip())
            except ValueError:
                raise ValueError("%s line %d: %r is not a number" % (path, i, row[col]))
            if not math.isfinite(v) or v <= 0:
                raise ValueError("%s line %d: prices must be positive and finite" % (path, i))
            prices.append(v)
    if len(prices) < 300:
        raise ValueError("%s: need at least 300 prices (got %d); the slow average alone needs 200" % (path, len(prices)))
    return prices


def daily_sigma(prices):
    r = [prices[t] / prices[t - 1] - 1.0 for t in range(1, len(prices))]
    m = sum(r) / len(r)
    return math.sqrt(sum((x - m) ** 2 for x in r) / (len(r) - 1))


def check(prices, paths, cost_bps, seed, names=None):
    """Compare a real price history with a zero-drift null of the same length and volatility."""
    names = names or list(strategies.REGISTRY)
    sigma = daily_sigma(prices)
    days = len(prices) - 1
    real = evaluate(prices, cost_bps, names)
    null = null_run(paths, days, 0.0, sigma, cost_bps, seed, names)
    n_tests = len([n for n in names if n != "buy_hold"])
    out = []
    for name in names:
        vals = sorted(r["net_sharpe"] for r in null[name])
        obs = real[name]["net_sharpe"]
        # add-one so a p-value is never reported as exactly zero
        p = (sum(1 for v in vals if v >= obs) + 1) / (len(vals) + 1)
        out.append({"name": name, "net_sharpe": obs, "gross_sharpe": real[name]["gross_sharpe"],
                    "null_median": percentile(vals, 0.5), "null_p95": percentile(vals, 0.95),
                    "p_value": p, "bonferroni_alpha": 0.05 / max(n_tests, 1)})
    return {"sigma_daily": sigma, "days": days, "paths": paths, "n_tests": n_tests, "rows": out}
