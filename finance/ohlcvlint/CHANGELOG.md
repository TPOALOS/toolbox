# Changelog

## 1.0.0

First release.

- Twelve rules (OHLC001 to OHLC012): inconsistent bars, non-positive prices, negative volume, duplicate and out-of-order timestamps, gaps, extreme moves, possible unadjusted splits, one-bar spikes, stale closes, zero-volume runs, missing values.
- Timestamps as ISO dates/datetimes or epoch seconds/milliseconds; column names auto-detected (`close`, `adj close`, `price`, `o/h/l/c/v`).
- `--strict`, `--ignore RULE`, `--format json`, thresholds for every heuristic; exit code 1 on errors for CI use.
