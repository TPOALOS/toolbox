"""Lint OHLCV price data for the defects that quietly poison backtests (standard library only)."""
import csv
import datetime
import math

RULES = {
    "OHLC001": ("error", "inconsistent bar (high below open/close/low, or low above open/close/high)"),
    "OHLC002": ("error", "non-positive or non-finite price"),
    "OHLC003": ("error", "negative volume"),
    "OHLC004": ("error", "duplicate timestamp"),
    "OHLC005": ("error", "timestamps out of order"),
    "OHLC006": ("warn", "gap much larger than the usual bar interval"),
    "OHLC007": ("warn", "extreme close-to-close move"),
    "OHLC008": ("warn", "stale price: the close repeats for many bars"),
    "OHLC009": ("warn", "one-bar spike that reverts (likely bad tick)"),
    "OHLC010": ("error", "missing or unparsable value"),
    "OHLC011": ("warn", "run of zero-volume bars"),
    "OHLC012": ("warn", "possible unadjusted split (move close to a simple ratio)"),
}
SPLIT_RATIOS = (2, 3, 4, 5, 10, 1.5)
TS_NAMES = ("timestamp", "datetime", "date", "time")
FORMATS = ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d", "%d.%m.%Y")


def parse_ts(raw):
    """Return seconds (float) from ISO-ish text or epoch seconds/milliseconds, or raise ValueError."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("empty")
    try:
        v = float(s)
        if not math.isfinite(v):
            raise ValueError("non-finite")
        return v / 1000.0 if v > 1e11 else v
    except ValueError:
        pass
    s = s.rstrip("Z")
    if "+" in s[10:]:
        s = s[:10 + s[10:].index("+")]
    for f in FORMATS:
        try:
            return datetime.datetime.strptime(s, f).replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
    raise ValueError("unrecognised time format")


def _find(header, names):
    low = {h.strip().lower(): h for h in header}
    for n in names:
        if n in low:
            return low[n]
    return None


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        header = reader.fieldnames or []
        rows = list(reader)
    cols = {"ts": _find(header, TS_NAMES), "open": _find(header, ("open", "o")), "high": _find(header, ("high", "h")),
            "low": _find(header, ("low", "l")), "close": _find(header, ("close", "c", "adj close", "price")),
            "volume": _find(header, ("volume", "vol", "v"))}
    if cols["close"] is None:
        raise ValueError("%s: no close column (columns: %s)" % (path, ", ".join(header)))
    if not rows:
        raise ValueError("%s: no data rows" % path)
    return cols, rows


def lint(cols, rows, gap_factor=5.0, max_move=0.2, stale_run=5, zero_vol_run=5, spike=0.1):
    """Return a list of findings: dicts with rule, severity, line, message. Line numbers refer to the CSV file."""
    out = []

    def add(rule, line, msg):
        out.append({"rule": rule, "severity": RULES[rule][0], "line": line, "message": msg})

    bars = []  # (line, ts|None, o, h, l, c, v)
    for i, row in enumerate(rows, 2):
        vals = {}
        bad = False
        for k in ("open", "high", "low", "close", "volume"):
            col = cols.get(k)
            if col is None:
                vals[k] = None
                continue
            raw = (row.get(col) or "").strip()
            if raw == "":
                add("OHLC010", i, "%s is empty" % k)
                vals[k] = None
                bad = True
                continue
            try:
                v = float(raw)
            except ValueError:
                add("OHLC010", i, "%s %r is not a number" % (k, raw))
                vals[k] = None
                bad = True
                continue
            vals[k] = v
        ts = None
        if cols["ts"]:
            try:
                ts = parse_ts(row.get(cols["ts"]))
            except ValueError as exc:
                add("OHLC010", i, "timestamp %r: %s" % (row.get(cols["ts"]), exc))
        o, h, l, c, v = (vals[k] for k in ("open", "high", "low", "close", "volume"))
        for name, x in (("open", o), ("high", h), ("low", l), ("close", c)):
            if x is not None and (not math.isfinite(x) or x <= 0):
                add("OHLC002", i, "%s = %s" % (name, x))
                vals[name] = None
        o, h, l, c = (vals[k] for k in ("open", "high", "low", "close"))
        if v is not None and v < 0:
            add("OHLC003", i, "volume = %g" % v)
        if None not in (o, h, l, c):
            if h < max(o, c, l) or l > min(o, c, h):
                add("OHLC001", i, "O=%g H=%g L=%g C=%g" % (o, h, l, c))
        bars.append((i, ts, o, h, l, c, v))

    # timestamps: order, duplicates, gaps
    stamped = [(b[0], b[1]) for b in bars if b[1] is not None]
    seen = {}
    for line, ts in stamped:
        if ts in seen:
            add("OHLC004", line, "same timestamp as line %d" % seen[ts])
        else:
            seen[ts] = line
    for (l1, t1), (l2, t2) in zip(stamped, stamped[1:]):
        if t2 < t1:
            add("OHLC005", l2, "goes back in time compared with line %d" % l1)
    diffs = sorted(t2 - t1 for (_, t1), (_, t2) in zip(stamped, stamped[1:]) if t2 > t1)
    if diffs:
        med = diffs[len(diffs) // 2]
        for (l1, t1), (l2, t2) in zip(stamped, stamped[1:]):
            if t2 - t1 > gap_factor * med:
                add("OHLC006", l2, "%.1f x the median interval after line %d" % ((t2 - t1) / med, l1))

    # price-path rules, on bars with a usable close
    closes = [(b[0], b[5]) for b in bars if b[5] is not None]
    for (l1, c1), (l2, c2) in zip(closes, closes[1:]):
        r = c2 / c1 - 1.0
        if abs(r) > max_move:
            add("OHLC007", l2, "close moved %+.1f%% from line %d" % (r * 100, l1))
            ratio = c1 / c2 if c2 < c1 else c2 / c1
            for q in SPLIT_RATIOS:
                if abs(ratio - q) / q < 0.03:
                    add("OHLC012", l2, "close ratio %.2f is close to %g:1" % (ratio, q))
                    break
    for k in range(1, len(closes) - 1):
        (_, a), (lb, b), (_, c) = closes[k - 1], closes[k], closes[k + 1]
        if abs(b / a - 1) > spike and abs(c / a - 1) < spike / 2:
            add("OHLC009", lb, "close %g sits between %g and %g and reverts next bar" % (b, a, c))

    run = 1
    for k in range(1, len(closes) + 1):
        if k < len(closes) and closes[k][1] == closes[k - 1][1]:
            run += 1
            continue
        if run >= stale_run:
            add("OHLC008", closes[k - run][0], "close %g repeats for %d bars" % (closes[k - 1][1], run))
        run = 1

    if cols["volume"]:
        vols = [(b[0], b[6]) for b in bars if b[6] is not None]
        run = 0
        for k, (line, v) in enumerate(vols + [(None, 1.0)]):
            if v == 0:
                run += 1
                continue
            if run >= zero_vol_run:
                add("OHLC011", vols[k - run][0], "%d consecutive zero-volume bars" % run)
            run = 0

    out.sort(key=lambda f: (f["line"], f["rule"]))
    return out
