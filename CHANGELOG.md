# Changelog

## 1.0.0

First release.

- Slippage in bps against a reference price (positive = cost, for buys and sells alike), fees in bps, and the all-in cost per fill.
- Mean, median, p90, p95, notional-weighted cost and the share of fills with price improvement.
- Bootstrap 95% interval for the mean cost (seeded, reproducible).
- Breakdown by side, by symbol and by size tercile, with a flag when large fills cost significantly more.
- `--assumed-bps` verdict (optimistic, consistent, conservative) with exit code 1 when the backtest assumption was too low.
- Prints the cost to feed into `costmap` and `edgelab`.
