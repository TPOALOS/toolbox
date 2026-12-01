"""Walk-forward selection: choose the best variant on a trailing window, hold it for the next window, repeat."""
import math
import random

METRICS = ("sharpe", "mean", "total")


def _mean(x):
    return sum(x) / len(x)


def _sd(x):
    if len(x) < 2:
        return 0.0
    m = _mean(x)
    return math.sqrt(sum((v - m) ** 2 for v in x) / (len(x) - 1))


def sharpe(x, ppy):
    s = _sd(x)
    return 0.0 if s < 1e-15 else _mean(x) / s * math.sqrt(ppy)


def score(x, metric):
    if metric == "mean":
        return _mean(x)
    if metric == "total":
        p = 1.0
        for v in x:
            p *= 1.0 + v
        return p - 1.0
    s = _sd(x)
    return float("-inf") if s < 1e-15 and _mean(x) <= 0 else (float("inf") if s < 1e-15 else _mean(x) / s)


def windows(n, train, test):
    """(train_start, test_start, test_end) for each step; the last test window may be shorter."""
    out = []
    t = train
    while t < n:
        out.append((t - train, t, min(t + test, n)))
        t += test
    return out


def walk(data, train, test, metric="sharpe", switch_cost=0.0, chooser=None):
    """Run the walk-forward. Returns (oos_returns, picks) with picks = [(test_start, variant_index, is_score)].

    chooser(scores) -> index overrides the arg-max (used for the random-selection benchmark). switch_cost is charged
    (as a return) in the first period after the chosen variant changes.
    """
    k = len(data[0])
    oos, picks, prev = [], [], None
    for a, b, c in windows(len(data), train, test):
        scores = [score([data[t][j] for t in range(a, b)], metric) for j in range(k)]
        j = chooser(scores) if chooser else max(range(k), key=lambda i: (scores[i], -i))
        picks.append((b, j, scores[j]))
        for t in range(b, c):
            r = data[t][j]
            if t == b and prev is not None and j != prev:
                r -= switch_cost
            oos.append(r)
        prev = j
    return oos, picks


def random_benchmark(data, train, test, cost, ppy, n_random, seed):
    """Sorted annualised Sharpe ratios of n_random walk-forwards that pick a variant at random in every window.

    Uses per-window sums so each run costs O(windows) instead of re-scoring every window.
    """
    k = len(data[0])
    wins = windows(len(data), train, test)
    sums = [[sum(data[t][j] for t in range(b, c)) for j in range(k)] for _a, b, c in wins]
    sqs = [[sum(data[t][j] ** 2 for t in range(b, c)) for j in range(k)] for _a, b, c in wins]
    first = [[data[b][j] for j in range(k)] for _a, b, _c in wins]
    n = sum(c - b for _a, b, c in wins)
    rng = random.Random(seed)
    out = []
    for _ in range(n_random):
        s1 = s2 = 0.0
        prev = None
        for w in range(len(wins)):
            j = rng.randrange(k)
            s1 += sums[w][j]
            s2 += sqs[w][j]
            if prev is not None and j != prev and cost:
                r0 = first[w][j]
                s1 -= cost
                s2 += (r0 - cost) ** 2 - r0 ** 2
            prev = j
        m = s1 / n
        var = (s2 - n * m * m) / (n - 1) if n > 1 else 0.0
        out.append(0.0 if var <= 1e-30 else m / math.sqrt(var) * math.sqrt(ppy))
    out.sort()
    return out


def analyse(names, data, train, test, metric="sharpe", ppy=252.0, switch_cost_bps=0.0, n_random=1000, seed=1):
    n, k = len(data), len(names)
    if train < 2 or test < 1:
        raise ValueError("--train must be at least 2 and --test at least 1")
    if n < train + test:
        raise ValueError("need at least --train + --test = %d periods (got %d)" % (train + test, n))
    if metric not in METRICS:
        raise ValueError("metric must be one of %s" % ", ".join(METRICS))
    cost = switch_cost_bps / 1e4
    oos, picks = walk(data, train, test, metric, cost)
    start = train
    cols = [[data[t][j] for t in range(n)] for j in range(k)]
    oos_cols = [c[start:] for c in cols]
    equal = [_mean([data[t][j] for j in range(k)]) for t in range(start, n)]
    full = [sharpe(c, ppy) for c in cols]
    hindsight = max(range(k), key=lambda j: full[j])
    rand = random_benchmark(data, train, test, cost, ppy, n_random, seed)
    wf = sharpe(oos, ppy)
    beaten = sum(1 for v in rand if v >= wf)
    p_value = (beaten + 1) / (n_random + 1)
    is_scores = [s for _t, _j, s in picks if math.isfinite(s)]
    chosen = {}
    for _t, j, _s in picks:
        chosen[names[j]] = chosen.get(names[j], 0) + 1
    switches = sum(1 for a, b in zip(picks, picks[1:]) if a[1] != b[1])
    is_sharpe = _mean(is_scores) * math.sqrt(ppy) if metric == "sharpe" and is_scores else None
    eq = sharpe(equal, ppy)
    if p_value <= 0.05 and wf > eq:
        verdict = "SELECTION ADDS VALUE"
    elif p_value > 0.20:
        verdict = "NO EVIDENCE OF SKILL"
    else:
        verdict = "INCONCLUSIVE"
    return {
        "periods": n, "variants": k, "train": train, "test": test, "metric": metric, "windows": len(picks),
        "oos_periods": len(oos), "switch_cost_bps": switch_cost_bps,
        "walkforward_sharpe": wf, "in_sample_sharpe_of_winners": is_sharpe,
        "equal_weight_sharpe": eq,
        "hindsight_best": names[hindsight], "hindsight_best_full_sharpe": full[hindsight],
        "hindsight_best_oos_sharpe": sharpe(oos_cols[hindsight], ppy),
        "random_selection_median_sharpe": rand[len(rand) // 2], "random_selection_p95_sharpe": rand[int(0.95 * (len(rand) - 1))],
        "p_value_vs_random": p_value, "switches": switches,
        "picks": sorted(chosen.items(), key=lambda kv: -kv[1]),
        "verdict": verdict,
    }
