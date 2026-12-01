#!/usr/bin/env python3
"""diskwatch - know that a disk is filling up BEFORE it is full.

Reports space and inode usage per filesystem with warning/critical levels. With --history
it remembers each run and tells you how many days are left at the current growth rate.
With --top it lists the biggest items in a folder so you can see what is eating the disk.
Read-only, standard library only.
Exit codes: 0 = all fine, 1 = a warning or critical level was reached, 2 = usage error.
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import time

__version__ = "1.0.0"
DAY = 86400.0
MAX_HISTORY_LINES = 5000


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1000 or unit == "PB":
            return "%d B" % n if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1000.0


def usage_of(path):
    """Space and inode usage of the filesystem holding ``path``, computed like `df` (reserved blocks excluded)."""
    try:
        st = os.statvfs(path)
    except AttributeError:  # Windows has no statvfs
        total, _used, free = shutil.disk_usage(path)
        return {"used": total - free, "avail": free, "total": total, "inodes_used": None, "inodes_total": None}
    frsize = st.f_frsize or st.f_bsize
    used = (st.f_blocks - st.f_bfree) * frsize
    avail = st.f_bavail * frsize
    inodes_total = st.f_files or None
    return {"used": used, "avail": avail, "total": st.f_blocks * frsize,
            "inodes_used": (st.f_files - st.f_ffree) if st.f_files else None, "inodes_total": inodes_total}


def percent(used, avail):
    capacity = used + avail
    return 100.0 * used / capacity if capacity > 0 else 0.0


def level(pct, warn, crit):
    return "CRIT" if pct >= crit else "WARN" if pct >= warn else "OK"


def worst(*levels):
    order = {"OK": 0, "WARN": 1, "CRIT": 2}
    return max(levels, key=lambda lv: order[lv])


# ------------------------------------------------------------------ history

def load_history(path, key, since):
    """[(time, used_bytes)] samples for ``key`` newer than ``since``, oldest first."""
    samples = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    if rec["k"] == key and rec["t"] >= since:
                        samples.append((float(rec["t"]), float(rec["u"])))
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        return []
    return sorted(samples)


def append_history(path, key, now, used):
    """Add one sample, keeping the file small (rewritten atomically when it grows too long)."""
    line = json.dumps({"k": key, "t": round(now, 1), "u": int(used)}, sort_keys=True) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return
    if len(lines) > MAX_HISTORY_LINES:
        fd, tmp = tempfile.mkstemp(prefix=".diskwatch-", dir=os.path.dirname(os.path.abspath(path)))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.writelines(lines[-MAX_HISTORY_LINES // 2:])
        os.replace(tmp, path)


def days_until_full(samples, current_used, capacity, min_span=6 * 3600.0):
    """Least-squares growth rate over the samples -> days left, or None when it is not growing/not enough data."""
    if len(samples) < 3 or samples[-1][0] - samples[0][0] < min_span:
        return None
    n = float(len(samples))
    mean_t = sum(t for t, _ in samples) / n
    mean_u = sum(u for _, u in samples) / n
    var = sum((t - mean_t) ** 2 for t, _ in samples)
    if var == 0:
        return None
    slope = sum((t - mean_t) * (u - mean_u) for t, u in samples) / var  # bytes per second
    if slope <= 0:
        return None
    return max(0.0, (capacity - current_used) / slope / DAY)


# ---------------------------------------------------------------------- top

def tree_size(path, device, deadline):
    """Total size in bytes under ``path`` without following symlinks or leaving the device. Returns (bytes, complete)."""
    total, complete, stack = 0, True, [path]
    while stack:
        if time.monotonic() > deadline:
            return total, False
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if st.st_dev == device:
                            stack.append(entry.path)
                    else:
                        total += st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
        except OSError:
            continue
    return total, complete


def top_items(folder, count, seconds=30.0):
    """The ``count`` biggest immediate children of ``folder``: ([(name, bytes, kind)], complete)."""
    deadline = time.monotonic() + seconds
    device = os.stat(folder).st_dev
    items, complete = [], True
    with os.scandir(folder) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            if st.st_dev != device:
                continue
            size, ok = tree_size(entry.path, device, deadline)
            complete = complete and ok
            items.append((entry.name, size, "dir"))
        else:
            items.append((entry.name, st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size, "file"))
    items.sort(key=lambda x: (-x[1], x[0]))
    return items[:count], complete


# ------------------------------------------------------------------- report

def check_path(path, warn, crit, inode_warn, inode_crit, history=None, warn_days=14.0, crit_days=3.0,
               window_days=14.0, now=None, usage_fn=usage_of):
    now = time.time() if now is None else now
    real = os.path.realpath(path)
    u = usage_fn(real)
    pct = percent(u["used"], u["avail"])
    res = {"path": path, "used": u["used"], "avail": u["avail"], "total": u["total"], "percent": round(pct, 1),
           "level": level(pct, warn, crit), "inode_percent": None, "days_left": None, "notes": []}
    if u.get("inodes_total"):
        ipct = 100.0 * u["inodes_used"] / u["inodes_total"]
        res["inode_percent"] = round(ipct, 1)
        res["level"] = worst(res["level"], level(ipct, inode_warn, inode_crit))
    if history:
        samples = load_history(history, real, now - window_days * DAY)
        left = days_until_full(samples + [(now, u["used"])], u["used"], u["used"] + u["avail"])
        if left is not None:
            res["days_left"] = round(left, 1)
            res["level"] = worst(res["level"], "CRIT" if left < crit_days else "WARN" if left < warn_days else "OK")
        elif len(samples) < 2:
            res["notes"].append("collecting history: a forecast needs a few runs spread over at least 6 hours")
        append_history(history, real, now, u["used"])
    return res


def default_paths():
    paths, seen = [], set()
    for p in ("/", os.path.expanduser("~")):
        try:
            dev = os.stat(p).st_dev
        except OSError:
            continue
        if dev not in seen:
            seen.add(dev)
            paths.append(p)
    return paths


def render(res):
    line = "%-4s %-20s %5.1f%%  %s used of %s, %s free" % (
        res["level"], res["path"], res["percent"], human(res["used"]), human(res["used"] + res["avail"]), human(res["avail"]))
    if res["inode_percent"] is not None:
        line += "; inodes %.1f%%" % res["inode_percent"]
    if res["days_left"] is not None:
        line += "; full in ~%.1f days at the current rate" % res["days_left"]
    return line


def main(argv=None, usage_fn=usage_of):
    ap = argparse.ArgumentParser(description="Warn about filling disks, with a days-until-full forecast.")
    ap.add_argument("paths", nargs="*", help="paths on the filesystems to check (default: / and your home if it is a different one)")
    ap.add_argument("--warn", type=float, default=80, help="warning at this percent used (default 80)")
    ap.add_argument("--crit", type=float, default=90, help="critical at this percent used (default 90)")
    ap.add_argument("--inode-warn", type=float, default=80)
    ap.add_argument("--inode-crit", type=float, default=90)
    ap.add_argument("--history", metavar="FILE", help="remember each run here to forecast days until full")
    ap.add_argument("--warn-days", type=float, default=14, help="warn when fewer days are left (default 14)")
    ap.add_argument("--crit-days", type=float, default=3, help="critical when fewer days are left (default 3)")
    ap.add_argument("--top", type=int, metavar="N", help="also list the N biggest items in --top-dir")
    ap.add_argument("--top-dir", help="folder for --top (default: the first path)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    if not 0 < args.warn < args.crit <= 100:
        print("diskwatch: need 0 < --warn < --crit <= 100", file=sys.stderr)
        return 2
    paths = args.paths or default_paths()
    results = []
    for p in paths:
        if not os.path.exists(p):
            print("diskwatch: no such path: %s" % p, file=sys.stderr)
            return 2
        try:
            results.append(check_path(p, args.warn, args.crit, args.inode_warn, args.inode_crit, args.history,
                                      args.warn_days, args.crit_days, usage_fn=usage_fn))
        except OSError as exc:
            print("diskwatch: %s: %s" % (p, exc.strerror or exc), file=sys.stderr)
            return 2
    top = None
    if args.top:
        folder = args.top_dir or paths[0]
        try:
            items, complete = top_items(folder, args.top)
        except OSError as exc:
            print("diskwatch: %s: %s" % (folder, exc.strerror or exc), file=sys.stderr)
            return 2
        top = {"folder": folder, "complete": complete,
               "items": [{"name": n, "bytes": b, "kind": k} for n, b, k in items]}
    if args.json:
        print(json.dumps({"filesystems": results, "top": top}, indent=2))
    else:
        for r in results:
            print(render(r))
            for note in r["notes"]:
                print("     note: %s" % note)
        if top:
            print("\nBiggest items in %s%s:" % (top["folder"], "" if top["complete"] else " (stopped early, sizes are lower bounds)"))
            for it in top["items"]:
                print("  %10s  %s%s" % (human(it["bytes"]), it["name"], "/" if it["kind"] == "dir" else ""))
    return 1 if any(r["level"] != "OK" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
