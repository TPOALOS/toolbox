"""Classic rules. Each takes a price list and returns positions (0 or 1, long/flat).

pos[t] is decided from prices[0..t] only and is held over the NEXT period's return.
"""
import math


def buy_hold(p):
    return [1] * len(p)


def sma_cross(p, fast=50, slow=200):
    n = len(p)
    pos = [0] * n
    cs = [0.0]
    for v in p:
        cs.append(cs[-1] + v)
    for t in range(slow - 1, n):
        f = (cs[t + 1] - cs[t + 1 - fast]) / fast
        s = (cs[t + 1] - cs[t + 1 - slow]) / slow
        pos[t] = 1 if f > s else 0
    return pos


def momentum(p, lookback=126):
    n = len(p)
    pos = [0] * n
    for t in range(lookback, n):
        pos[t] = 1 if p[t] > p[t - lookback] else 0
    return pos


def breakout(p, entry=55, exit_=20):
    n = len(p)
    pos = [0] * n
    state = 0
    for t in range(entry, n):
        if state == 0 and p[t] > max(p[t - entry:t]):
            state = 1
        elif state == 1 and p[t] < min(p[t - exit_:t]):
            state = 0
        pos[t] = state
    return pos


def rsi_reversion(p, period=14, low=30.0, exit_=50.0):
    n = len(p)
    pos = [0] * n
    if n <= period:
        return pos
    gain = loss = 0.0
    for t in range(1, period + 1):
        d = p[t] - p[t - 1]
        gain += max(d, 0.0)
        loss += max(-d, 0.0)
    gain /= period
    loss /= period
    state = 0
    for t in range(period, n):
        if t > period:
            d = p[t] - p[t - 1]
            gain = (gain * (period - 1) + max(d, 0.0)) / period
            loss = (loss * (period - 1) + max(-d, 0.0)) / period
        rsi = 100.0 if loss == 0 else 100.0 - 100.0 / (1.0 + gain / loss)
        if state == 0 and rsi < low:
            state = 1
        elif state == 1 and rsi >= exit_:
            state = 0
        pos[t] = state
    return pos


def zscore_reversion(p, window=20, entry=-2.0):
    n = len(p)
    pos = [0] * n
    state = 0
    for t in range(window - 1, n):
        w = p[t - window + 1:t + 1]
        m = sum(w) / window
        sd = math.sqrt(sum((x - m) ** 2 for x in w) / (window - 1))
        z = 0.0 if sd < 1e-12 else (p[t] - m) / sd
        if state == 0 and z < entry:
            state = 1
        elif state == 1 and z >= 0:
            state = 0
        pos[t] = state
    return pos


# name -> (function, one-line description)
REGISTRY = {
    "buy_hold": (buy_hold, "Always long. The reference every rule must beat."),
    "sma_cross_50_200": (sma_cross, "Long when the 50-day average is above the 200-day average, else flat."),
    "momentum_126": (momentum, "Long when price is above its level 126 days ago, else flat."),
    "breakout_55_20": (breakout, "Donchian: buy a new 55-day high, exit on a new 20-day low."),
    "rsi14_reversion": (rsi_reversion, "Buy when RSI(14) < 30, exit when it recovers to 50."),
    "zscore20_reversion": (zscore_reversion, "Buy when price is 2 standard deviations below its 20-day mean, exit at the mean."),
}
