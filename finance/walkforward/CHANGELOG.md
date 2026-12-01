# Changelog

## 1.0.0

First release.

- Walk-forward selection: choose the best variant on a trailing window (by Sharpe, mean or total return), hold it for the next window, repeat.
- Compares the out-of-sample result with the winners' in-sample Sharpe, an equal-weight mix, the best variant in hindsight, and 1,000 random-pick walk-forwards (p-value).
- Verdicts: SELECTION ADDS VALUE, INCONCLUSIVE, NO EVIDENCE OF SKILL. The false-positive rate on pure noise is about 5% (tested).
- Optional switching cost when the chosen variant changes; percent values; newest-first files are reversed, unsorted dates are an error.
- Text or JSON output.
