# slipcheck

[![tests](https://github.com/TPOALOS/slipcheck/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/slipcheck/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Did your backtest assume the cost you actually paid?** Every backtest assumes a cost per trade. Your broker's fills tell you the real one.
`slipcheck` reads a CSV of your fills, measures slippage against the price you expected plus fees, puts a **bootstrap interval** around the average, and tells you
whether your backtest's assumption was optimistic, consistent or conservative.

Pure Python standard library: no pandas, no numpy, no install step. Read-only.

```bash
python3 examples/make_sample.py
python3 -m slipcheck examples/fills.csv --assumed-bps 2
```

```
400 fills

                    mean   median      p90      p95
  slippage (bps)    2.42     2.28     6.58     8.01
  fees (bps)        3.00
  all-in (bps)      5.42     5.28     9.58    11.01

  95% interval for the mean all-in cost   5.11 .. 5.72 bps
  by size: small 4.78 bps (n=133), medium 5.15 bps (n=134), large 6.34 bps (n=133)
           large fills cost 1.56 bps more than small ones: size matters (market impact?)

Backtest assumed 2.00 bps per fill: OPTIMISTIC.
Use --cost-bps 5.4 in costmap and edgelab (cost per unit of turnover, one fill = one-way).
```

## Input

One row per fill. Column names are matched case-insensitively:

| column | meaning | accepted names |
| --- | --- | --- |
| side | buy or sell | `side`, `action`, `direction` (`buy`/`b`/`long`, `sell`/`s`/`short`) |
| qty | quantity filled, positive | `qty`, `quantity`, `size`, `amount` |
| price | your average fill price | `price`, `fill_price`, `avg_price` |
| ref price | the price you expected (decision or arrival price, mid at order time) | `ref_price`, `expected_price`, `decision_price`, `arrival_price`, `mid` |
| fee | total fee for the fill as a positive cost (optional) | `fee`, `fees`, `commission` |
| symbol | optional, adds a per-symbol breakdown | `symbol`, `ticker`, `pair` |

Slippage in bps = `side x (price - ref) / ref x 10000`, so a buy filled above the reference and a sell filled below it are both positive costs. Fee bps = `fee / (qty x price) x 10000`.

## Options

```bash
python3 -m slipcheck FILE [--assumed-bps 5] [--bootstrap 2000] [--seed 1] [--format text|json]
```

Exit code `1` means the assumed cost was optimistic (below the interval), `2` means bad input, so you can gate a pipeline.

## Limits

- The result is only as good as the reference price. A stale quote or a reference taken after the order was sent biases the cost, usually downwards.
- The interval treats fills as independent. Costs cluster in stressed markets, so the real uncertainty is wider.
- One fill is treated as one-way trading; costs per round trip are twice the per-fill figure.
- Fills you never got (cancelled or missed orders) are invisible here, and they are often the expensive ones.
- Not financial advice.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
