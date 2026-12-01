# strategy-graveyard

[![tests](https://github.com/TPOALOS/strategy-graveyard/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/strategy-graveyard/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**What does luck look like?** Before believing a backtest, you need to know how good a *useless* rule can look. `strategy-graveyard` runs classic
trading rules on thousands of simulated markets where **no edge exists by construction**, and shows how often each one still looks like a winner. Then it
runs the same rules on **your** price history and tells you whether the result is distinguishable from that luck.

The graveyard is honest about what it is: a **null-market** graveyard, not a catalogue of real-market failures. It uses seeded random walks, so every
number is reproducible, and it needs no data download. See [TOMBSTONES.md](TOMBSTONES.md) for the full write-up (500 paths, seed 1).

Pure Python standard library: no pandas, no numpy, no install step.

## Run the null

```bash
python3 -m graveyard run --paths 200 --days 1260 --cost-bps 5
```

```
rule                     med      p5     p95    best | net med net best |     FP  FPnet turn/y
buy_hold                0.02   -0.62    0.78    1.21 |    0.02    1.21 |   4.0%   4.0%    0.2
sma_cross_50_200       -0.06   -0.79    0.78    1.12 |   -0.07    1.11 |   3.0%   3.0%    1.4
momentum_126            0.00   -0.73    0.60    1.35 |   -0.04    1.34 |   3.0%   3.0%    8.6
...
```

Read it as: with no edge anywhere, the **luckiest** of 100 paths still shows a Sharpe above 1 for every rule, and roughly 5% of paths look
"significant" (t > 1.96). If you test many variants and keep the best, you are shopping in the right-hand column.

## Check your own prices

```bash
python3 -m graveyard check examples/sample_prices.csv --col close --paths 500
```

```
rule                    gross      net |  null med  null p95 |  p-value  verdict
sma_cross_50_200         0.61     0.60 |     -0.10      0.86 |   0.1095  indistinguishable from luck
momentum_126             0.43     0.40 |     -0.10      0.69 |   0.1891  indistinguishable from luck
...
```

A Sharpe of 0.6 sounds decent, yet 11% of zero-edge markets of the same length and volatility did at least as well. The p-value is the share of null
paths whose net Sharpe was at least as high; the verdict uses a Bonferroni threshold (0.05 divided by the number of rules tested).

## Commands

```bash
python3 -m graveyard list
python3 -m graveyard run   [--paths 200] [--days 1260] [--sigma 0.01] [--mu 0] [--cost-bps 5] [--seed 1] [--format text|json|md]
python3 -m graveyard check FILE [--col close] [--paths 500] [--cost-bps 5] [--seed 1] [--format text|json]
```

`--mu` lets you plant a real drift to see how much edge each rule needs before it separates from luck.

## Rules

| rule | description |
| --- | --- |
| `buy_hold` | always long; the reference |
| `sma_cross_50_200` | long when the 50-day average is above the 200-day average |
| `momentum_126` | long when price is above its level 126 days ago |
| `breakout_55_20` | Donchian: buy a 55-day high, exit on a 20-day low |
| `rsi14_reversion` | buy RSI(14) < 30, exit at 50 |
| `zscore20_reversion` | buy 2 standard deviations below the 20-day mean, exit at the mean |

All rules are long/flat, decide from prices up to day *t* only and earn the return of day *t+1* (the tests change the future and assert the past
positions do not move). Costs are charged per unit of turnover.

## Limits

- The null is a plain geometric random walk: no volatility clustering, fat tails, autocorrelation or regime changes. It is a **floor** for luck; real
  markets can produce lucky-looking results more easily than this does.
- A rule that passes `check` has beaten this null, which is necessary but not sufficient evidence of an edge. Pair it with a holdout and a trial count.
- Rules and their parameters are fixed classics; nothing here is tuned.
- Not financial advice.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
