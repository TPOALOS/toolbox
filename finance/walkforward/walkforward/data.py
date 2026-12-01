"""Read a CSV of per-period returns, one column per strategy variant."""
import csv
import datetime
import math

DATE_NAMES = {"date", "datetime", "timestamp", "time", "period", "day", "month"}


class DataError(ValueError):
    pass


def _num(text):
    t = (text or "").strip()
    pct = t.endswith("%")
    v = float(t[:-1] if pct else t)
    if not math.isfinite(v):
        raise ValueError("not finite")
    return v / 100.0 if pct else v


def _time(text):
    t = (text or "").strip()
    try:
        return float(t)
    except ValueError:
        pass
    t = t.replace("/", "-")
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        d = datetime.datetime.fromisoformat(t)
    except ValueError:
        d = datetime.datetime.strptime(t, "%Y-%m")
    if d.tzinfo is not None:
        d = d.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return (d - datetime.datetime(1970, 1, 1)).total_seconds()


def load(path, columns=None, date_column=None):
    """Return (names, rows, labels, warnings): rows[t][j] is the return of variant j in period t, oldest first."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [r for r in csv.reader(fh) if any(c.strip() for c in r)]
    if len(rows) < 2:
        raise DataError("%s has no data rows" % path)
    header = [h.strip() for h in rows[0]]
    body = rows[1:]
    warnings = []
    if date_column is not None:
        if date_column not in header:
            raise DataError("date column %r not found (columns: %s)" % (date_column, ", ".join(header)))
        date_idx = header.index(date_column)
    else:
        date_idx = next((i for i, h in enumerate(header) if h.lower() in DATE_NAMES), None)
    labels = None
    if date_idx is not None:
        labels = [(r[date_idx] if date_idx < len(r) else "").strip() for r in body]
        try:
            times = [_time(x) for x in labels]
        except ValueError:
            times = None
        if times:
            if len(times) > 1 and all(times[i] > times[i + 1] for i in range(len(times) - 1)):
                body, labels = body[::-1], labels[::-1]
                warnings.append("rows were newest first; they were reversed so that time runs forwards")
            else:
                for i in range(len(times) - 1):
                    if times[i + 1] <= times[i]:
                        raise DataError("%s: date %r on data row %d is not after the row before it; sort the file by date "
                                        "and remove duplicates" % (path, labels[i + 1], i + 2))
    idx = [i for i in range(len(header)) if i != date_idx]
    if columns:
        missing = [c for c in columns if c not in header]
        if missing:
            raise DataError("column(s) not found: %s (columns: %s)" % (", ".join(missing), ", ".join(header)))
        idx = [header.index(c) for c in columns]
    names, data_cols = [], []
    for j in idx:
        col = []
        try:
            for r in body:
                col.append(_num(r[j] if j < len(r) else ""))
        except ValueError:
            if columns:
                raise DataError("column %r has a value that is not a number on data row %d" % (header[j], len(col) + 2))
            warnings.append("skipped non-numeric column %r" % header[j])
            continue
        if any(v <= -1.0 for v in col):
            raise DataError("column %r has a return of -100%% or worse; give per-period returns, not prices" % header[j])
        names.append(header[j])
        data_cols.append(col)
    if len(names) < 2:
        raise DataError("need at least two numeric variant columns to choose between (found %d)" % len(names))
    data = [[c[t] for c in data_cols] for t in range(len(body))]
    return names, data, labels, warnings
