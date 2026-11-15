# Changelog

## 1.0.0

First release.

- Six classic long/flat rules (buy and hold, SMA 50/200, 126-day momentum, Donchian breakout, RSI(14) reversion, z-score reversion), each deciding from past prices only (tested).
- `run`: runs every rule on seeded zero-drift random walks and reports the Sharpe distribution, the luckiest path and the false-positive rate, gross and net of costs.
- `check`: runs the rules on your price history and compares each with a null of the same length and volatility, with a Bonferroni-adjusted verdict.
- `list`, `--format json|md`, and a committed `TOMBSTONES.md` generated with seed 1.
