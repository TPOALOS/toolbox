"""Command line interface."""
import argparse
import json
import sys

from . import DISCLAIMER, __version__, core


def build_parser():
    ap = argparse.ArgumentParser(prog="ohlcvlint", description="Lint OHLCV price data for bad ticks, gaps, splits and stale prices.")
    ap.add_argument("--version", action="version", version="ohlcvlint " + __version__)
    ap.add_argument("file", nargs="?", help="CSV with a close column (and optionally timestamp, open, high, low, volume)")
    ap.add_argument("--gap-factor", type=float, default=5.0, help="flag gaps larger than this multiple of the median interval (default 5)")
    ap.add_argument("--max-move", type=float, default=0.2, help="flag close-to-close moves above this fraction (default 0.2)")
    ap.add_argument("--stale-run", type=int, default=5, help="flag this many identical closes in a row (default 5)")
    ap.add_argument("--zero-volume-run", type=int, default=5, help="flag this many zero-volume bars in a row (default 5)")
    ap.add_argument("--spike", type=float, default=0.1, help="flag one-bar spikes above this fraction that revert (default 0.1)")
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too, not only errors")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule, e.g. OHLC006 (repeatable)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    ap.add_argument("--max-lines", type=int, default=200, help="print at most this many findings in text mode (default 200)")
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    if a.list_rules:
        for rid, (sev, desc) in core.RULES.items():
            print("%s  %-5s  %s" % (rid, sev, desc))
        return 0
    if not a.file:
        print("ohlcvlint: error: a CSV file is required", file=sys.stderr)
        return 2
    unknown = [r for r in a.ignore if r not in core.RULES]
    if unknown:
        print("ohlcvlint: error: unknown rule(s): %s" % ", ".join(unknown), file=sys.stderr)
        return 2
    try:
        if a.gap_factor <= 1 or a.max_move <= 0 or a.stale_run < 2 or a.zero_volume_run < 2 or a.spike <= 0:
            raise ValueError("thresholds out of range")
        cols, rows = core.load(a.file)
        findings = [f for f in core.lint(cols, rows, a.gap_factor, a.max_move, a.stale_run, a.zero_volume_run, a.spike)
                    if f["rule"] not in a.ignore]
    except (ValueError, OSError) as exc:
        print("ohlcvlint: error: %s" % exc, file=sys.stderr)
        return 2
    errors = sum(1 for f in findings if f["severity"] == "error")
    warns = len(findings) - errors
    if a.format == "json":
        print(json.dumps({"file": a.file, "bars": len(rows), "errors": errors, "warnings": warns, "findings": findings}, indent=2))
    else:
        for f in findings[:a.max_lines]:
            print("%s:%d  %s  %-5s  %s" % (a.file, f["line"], f["rule"], f["severity"], f["message"]))
        if len(findings) > a.max_lines:
            print("... %d more (raise --max-lines or use --format json)" % (len(findings) - a.max_lines))
        print("")
        print("%d bars checked: %d error(s), %d warning(s)" % (len(rows), errors, warns))
        print("A clean result means these checks found nothing, not that the data is correct.")
        print(DISCLAIMER)
    return 1 if errors or (a.strict and warns) else 0
