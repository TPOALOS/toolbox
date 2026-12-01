# costmap

[![tests](https://github.com/TPOALOS/costmap/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/costmap/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Where does your strategy die?** A single Sharpe ratio hides the two things that usually kill an edge: **transaction costs** and
**the market regime you traded in**. `costmap` lays net Sharpe out on a grid of cost level x regime, and prints the **breakeven cost** for
each regime, so you can see at a glance that "it works" really means "it works in calm markets below 5 bps".

Pure Python standard library: no pandas, no numpy, no install step.

```bash
python3 examples/make_sample.py
python3 -m costmap examples/sample.csv --market-col market
```

```
cost (bps)       high      low      mid      all
periods          1054      982      914     3000
------------------------------------------------
0               -0.12     2.01     0.27     0.60
1               -0.19     1.90     0.20     0.52
2               -0.26     1.79     0.12     0.44
5               -0.46     1.47    -0.10     0.21
10              -0.80     0.94    -0.46    -0.18
20              -1.48    -0.13    -1.20    -0.96
50              -3.53    -3.33    -3.40    -3.30
------------------------------------------------
breakeven         0.0     18.8      3.7      7.7
```

The sample strategy looks fine overall (0.60 gross) but the whole edge lives in the low-volatility regime, and it is gone at 20 bps.

## Input

A CSV with one row per period in time order:

| column | meaning |
| --- | --- |
| `ret` | gross strategy return per period, as a fraction (`--ret-col`) |
| `turnover` | fraction of capital traded that period (`--turnover-col`) |
| `market` | optional market returns, for derived volatility regimes (`--market-col`) |
| any text column | optional regime labels of your own (`--regime-col`) |

Net return = `ret - turnover x cost`.

## Options

```bash
python3 -m costmap FILE [--market-col C | --regime-col C] [--vol-window 20] [--costs 0,2,5,10]
                        [--periods-per-year 252] [--min-obs 20] [--format text|json|html] [--output FILE] [--color]
```

- `--format html --output map.html` writes a self-contained heat-map table.
- `--costs` takes basis points per unit of turnover.

## How regimes are labelled

With `--market-col`, volatility at period *t* is the standard deviation of the `--vol-window` market returns ending at *t-1*. It is ranked against
**all earlier** volatility readings (expanding terciles) into `low`, `mid` and `high`. Nothing from period *t* or later enters its label, which the tests
check directly. The first `--vol-window` periods plus a 30-reading warm-up are unlabelled and count only in the `all` column.

## Limits

- A regime column is **conditional**: its Sharpe uses only that regime's periods (not contiguous in time) and is annualised with `--periods-per-year`.
- Cells with fewer than `--min-obs` observations show `n/a`.
- The cost model is linear in turnover. It ignores market impact, spread widening in stress and borrow costs.
- Not financial advice.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
