# Changelog

## 1.0.0

First release.

- Net Sharpe grid across cost levels and regimes, with closed-form breakeven cost per regime.
- Regimes from your own label column, or low/mid/high volatility derived from a market return column using only past data (expanding terciles over a trailing window), so labels never see the future.
- Cells with too few observations show `n/a` instead of a noisy number.
- Text (optional ANSI colour), JSON and self-contained HTML heat-map output.
