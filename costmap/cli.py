"""Command line interface."""
import argparse
import sys

from . import DISCLAIMER, __version__, core, render


def build_parser():
    ap = argparse.ArgumentParser(prog="costmap", description="Map net Sharpe across transaction costs and market regimes.")
    ap.add_argument("--version", action="version", version="costmap " + __version__)
    ap.add_argument("file", help="CSV, one row per period in time order")
    ap.add_argument("--ret-col", default="ret", help="gross strategy return per period as a fraction (default ret)")
    ap.add_argument("--turnover-col", default="turnover", help="fraction of capital traded per period (default turnover)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--regime-col", help="column holding your own regime labels (text)")
    g.add_argument("--market-col", help="market return column; low/mid/high volatility regimes are derived from it without look-ahead")
    ap.add_argument("--vol-window", type=int, default=20, help="trailing window for --market-col volatility (default 20)")
    ap.add_argument("--costs", help="comma-separated cost levels in bps (default 0,1,2,5,10,20,50)")
    ap.add_argument("--periods-per-year", type=float, default=252.0)
    ap.add_argument("--min-obs", type=int, default=core.MIN_N, help="observations needed before a cell is shown (default %d)" % core.MIN_N)
    ap.add_argument("--format", choices=["text", "json", "html"], default="text")
    ap.add_argument("--output", help="write to this file instead of stdout (html needs it or prints to stdout)")
    ap.add_argument("--color", action="store_true", help="ANSI colour in text output")
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        costs = core.DEFAULT_COSTS
        if a.costs:
            try:
                costs = tuple(float(c) for c in a.costs.split(","))
            except ValueError:
                raise ValueError("--costs must be comma-separated numbers")
            if any(c < 0 for c in costs):
                raise ValueError("--costs must be >= 0")
        if a.vol_window < 5:
            raise ValueError("--vol-window must be at least 5")
        d = core.load(a.file, a.ret_col, a.turnover_col, a.regime_col, a.market_col)
        labels = d["regime"]
        if a.market_col:
            labels = core.vol_regimes(d["vol_series"], a.vol_window)
        grid = core.build_grid(d["ret"], d["turnover"], labels, costs, a.periods_per_year, a.min_obs)
    except (ValueError, OSError) as exc:
        print("costmap: error: %s" % exc, file=sys.stderr)
        return 2

    if a.format == "json":
        out = render.as_json(grid)
    elif a.format == "html":
        out = render.page(grid, title="costmap: " + a.file)
    else:
        out = render.text(grid, color=a.color and not a.output) + "\n\n" + DISCLAIMER
    if a.output:
        try:
            with open(a.output, "w", encoding="utf-8") as fh:
                fh.write(out + "\n")
        except OSError as exc:
            print("costmap: error: %s" % exc, file=sys.stderr)
            return 2
        print("wrote %s" % a.output)
    else:
        print(out)
    return 0
