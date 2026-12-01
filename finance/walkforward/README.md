# walkforward

![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Is picking the best variant skill, or luck?** You test 40 parameter settings, keep the one with the best Sharpe, and the backtest
looks great. `walkforward` replays that decision honestly: at every step it chooses the winner using only the past, holds it for the
next period, and compares the result with **random picks over the same data**. If choosing on past performance does no better than
choosing at random, the winner's Sharpe was selection luck.

Pure Python standard library: no pandas, no numpy, no install step.

```bash
python3 examples/make_sample.py          # writes noise.csv (no edge anywhere) and skill.csv (a few real edges)
python3 -m walkforward examples/noise.csv --train 252 --test 63
```

```
1500 periods, 40 variants; choose on 252, hold for 63 (20 windows, 1248 out-of-sample periods), by sharpe

  Sharpe (annualised)
    winners, in the window they won            1.63
    walk-forward, out of sample                 0.01
    equal weight of all variants               -0.33
    random pick each window (median / p95)     -0.16 / 0.40
    best variant in hindsight, full sample      0.60   (v24: what a backtest of the winner would show)

  p-value vs random selection   0.3087
  winner changed                12 of 19 windows
  most chosen                   v24 x3, v26 x3, v37 x3, v22 x2, v01 x2

Verdict: NO EVIDENCE OF SKILL
  Choosing on past performance did not beat random choice by more than luck allows. The winners' in-sample Sharpe is mostly selection luck.
```

Every window's winner looked good where it won (Sharpe 1.63), and out of sample it earned nothing (0.01), well inside what random
picks achieve. On `skill.csv`, where three variants carry a real edge, the same test says:

```
  Sharpe (annualised)
    winners, in the window they won            1.98
    walk-forward, out of sample                 0.80
    equal weight of all variants                0.02
    random pick each window (median / p95)      0.02 / 0.59
    best variant in hindsight, full sample      1.37   (v03: what a backtest of the winner would show)

  p-value vs random selection   0.0200
  winner changed                9 of 19 windows
  most chosen                   v03 x9, v32 x4, v24 x2, v17 x1, v29 x1

Verdict: SELECTION ADDS VALUE
  Choosing on past performance beat random choice and the equal-weight mix out of sample.
```

## Input

A CSV with one row per period, oldest first, and **one column of returns per variant** (fractions such as `0.004`, or `0.4%`). A
column called `date`, `time`, `timestamp`, `day`, ... is used to check the order: a file sorted newest first is reversed with a warning,
and out-of-order or repeated dates are an error. Non-numeric columns are skipped with a warning.

Most backtesting tools can export the daily returns of every parameter combination of a sweep; that is exactly this file.

## Options

```bash
python3 -m walkforward FILE --train N --test M [--metric sharpe|mean|total] [--col NAME ...] [--switch-cost-bps 5]
                            [--periods-per-year 252] [--random 1000] [--seed 1] [--date-column C] [--format text|json]
```

- `--train` / `--test`: periods used to choose, and periods the choice is then held for.
- `--switch-cost-bps`: cost charged in the first period after the chosen variant changes, so a selection that flips every window pays for it.
- `--random`: how many random-pick walk-forwards form the luck benchmark (seeded, so results are reproducible).

## How it decides

| Number | Meaning |
| --- | --- |
| winners, in the window they won | average in-sample Sharpe of each window's winner: what selection *seems* to buy |
| walk-forward, out of sample | the Sharpe you would actually have earned by following the rule |
| equal weight | the simple alternative of holding every variant |
| random pick (median / p95) | the same walk-forward, choosing at random in each window, repeated `--random` times |
| best variant in hindsight | the full-sample Sharpe of the best column: what a backtest of the final winner would report |
| p-value vs random | share of random-pick runs that did at least as well as the rule |

**SELECTION ADDS VALUE** needs p <= 0.05 *and* a better Sharpe than the equal-weight mix. **NO EVIDENCE OF SKILL** means p > 0.20.
Anything in between is **INCONCLUSIVE**.

## Limits

- **Power depends on the edge and the data length.** In the tests, with 10 variants and 1,200 days, a variant with an annual Sharpe of
  about 2.4 was identified in roughly 9 of 10 datasets, one with a Sharpe of about 1.6 in only about 3 of 10. "No evidence" is not proof
  that no edge exists.
- With no edge anywhere, "adds value" still appears in about 5% of datasets, as a 5% test should. Trying many `--train`/`--test`
  combinations and keeping the best one brings the selection problem straight back.
- The random benchmark assumes the variants' returns are given. It does not model costs beyond the switching cost, capacity, or market impact.
- Not financial advice.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [backtestlint](https://github.com/TPOALOS/backtestlint) · [riskmetrics](https://github.com/TPOALOS/riskmetrics) · [edgelab](https://github.com/TPOALOS/edgelab) · [all tools](https://github.com/TPOALOS/toolbox)
