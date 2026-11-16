# ohlcvlint

[![tests](https://github.com/TPOALOS/ohlcvlint/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/ohlcvlint/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Is the data you are about to backtest on actually sane?** A single bad tick, a missed stock split or a block of missing days can create a
"winning" strategy out of nothing. `ohlcvlint` checks an OHLCV CSV for the defects that quietly poison backtests, points at the exact line, and
exits non-zero so it can gate a pipeline.

Pure Python standard library: no pandas, no numpy, no install step. Read-only: it never changes your file.

```bash
python3 examples/make_sample.py
python3 -m ohlcvlint examples/bad.csv
```

```
examples/bad.csv:12  OHLC001  error  O=93.3648 H=83.4203 L=92.6892 C=93.0879
examples/bad.csv:22  OHLC004  error  same timestamp as line 21
examples/bad.csv:42  OHLC006  warn   13.0 x the median interval after line 41
examples/bad.csv:62  OHLC007  warn   close moved -50.3% from line 61
examples/bad.csv:62  OHLC012  warn   close ratio 2.01 is close to 2:1
examples/bad.csv:82  OHLC009  warn   close 58.1273 sits between 41.323 and 41.323 and reverts next bar
examples/bad.csv:97  OHLC008  warn   close 41.199 repeats for 7 bars
...
112 bars checked: 8 error(s), 7 warning(s)
```

The sample file plants a bad bar, a duplicate date, eight missing days, an unadjusted 2:1 split, a bad-tick spike and a stale close; each is found.

## Rules

| id | severity | what it catches |
| --- | --- | --- |
| OHLC001 | error | high below open/close/low, or low above open/close/high |
| OHLC002 | error | zero, negative or non-finite price |
| OHLC003 | error | negative volume |
| OHLC004 | error | duplicate timestamp |
| OHLC005 | error | timestamps out of order |
| OHLC006 | warn | gap larger than `--gap-factor` x the median interval (default 5) |
| OHLC007 | warn | close-to-close move above `--max-move` (default 20%) |
| OHLC008 | warn | the same close for `--stale-run` bars (default 5) |
| OHLC009 | warn | a spike above `--spike` that reverts on the next bar (likely bad tick) |
| OHLC010 | error | missing, non-numeric or unparsable value |
| OHLC011 | warn | `--zero-volume-run` or more consecutive zero-volume bars (default 5) |
| OHLC012 | warn | a move whose ratio is within 3% of 1.5, 2, 3, 4, 5 or 10 to 1: possible unadjusted split |

`python3 -m ohlcvlint --list-rules` prints the same table.

## Options

```bash
python3 -m ohlcvlint FILE [--strict] [--ignore OHLC006] [--format json] [--max-move 0.2] [--gap-factor 5]
                          [--stale-run 5] [--zero-volume-run 5] [--spike 0.1] [--max-lines 200]
```

- Exit code `0` = no errors, `1` = errors (or warnings with `--strict`), `2` = bad usage or unreadable file.
- Columns are found case-insensitively: `timestamp`/`datetime`/`date`/`time`, `open`, `high`, `low`, `close` (also `adj close`, `price`) and `volume`. Only `close` is required, so close-only files work (bar-consistency checks are then skipped).
- Timestamps may be `2024-01-31`, `2024-01-31 09:30:00`, `2024-01-31T09:30:00Z` or epoch seconds/milliseconds.

## Limits

- The gap rule compares each gap with the file's median interval, so a weekend in daily data is fine, but it does not know exchange calendars or holidays.
- Thresholds are heuristics. A flagged 20% move can be real (earnings, crashes); tune or `--ignore` what does not apply to your market.
- Time zones are not interpreted: timestamps are treated as given.
- A clean result means these checks found nothing, not that the data is correct.
- Not financial advice.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
