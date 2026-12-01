"""Command line interface."""
import argparse
import json
import sys

from . import DISCLAIMER, __version__, core, data


def build_parser():
    ap = argparse.ArgumentParser(prog="walkforward",
                                 description="Pick the best variant on a trailing window, trade it on the next one, and see if "
                                             "that beats luck.")
    ap.add_argument("--version", action="version", version="walkforward " + __version__)
    ap.add_argument("file", help="CSV of per-period returns, one column per variant (optional date column)")
    ap.add_argument("--train", type=int, required=True, help="periods used to choose the winner")
    ap.add_argument("--test", type=int, required=True, help="periods the winner is then held for")
    ap.add_argument("--metric", choices=core.METRICS, default="sharpe", help="how the winner is chosen (default sharpe)")
    ap.add_argument("--col", action="append", metavar="NAME", help="only these variant columns (repeatable)")
    ap.add_argument("--date-column", help="date column (default: one named date, time, timestamp, ...)")
    ap.add_argument("--periods-per-year", type=float, default=252.0, help="annualisation (default 252)")
    ap.add_argument("--switch-cost-bps", type=float, default=0.0, help="cost charged each time the chosen variant changes")
    ap.add_argument("--random", type=int, default=1000, help="random-selection runs for the luck benchmark (default 1000)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    return ap


def render(r):
    L = ["%d periods, %d variants; choose on %d, hold for %d (%d windows, %d out-of-sample periods), by %s" % (
        r["periods"], r["variants"], r["train"], r["test"], r["windows"], r["oos_periods"], r["metric"]), ""]
    L.append("  Sharpe (annualised)")
    if r["in_sample_sharpe_of_winners"] is not None:
        L.append("    winners, in the window they won          %6.2f" % r["in_sample_sharpe_of_winners"])
    L.append("    walk-forward, out of sample               %6.2f" % r["walkforward_sharpe"])
    L.append("    equal weight of all variants              %6.2f" % r["equal_weight_sharpe"])
    L.append("    random pick each window (median / p95)    %6.2f / %.2f" % (r["random_selection_median_sharpe"], r["random_selection_p95_sharpe"]))
    L.append("    best variant in hindsight, full sample    %6.2f   (%s: what a backtest of the winner would show)" % (
        r["hindsight_best_full_sharpe"], r["hindsight_best"]))
    L.append("")
    L.append("  p-value vs random selection   %.4f" % r["p_value_vs_random"])
    L.append("  winner changed                %d of %d windows" % (r["switches"], max(r["windows"] - 1, 0)))
    L.append("  most chosen                   " + ", ".join("%s x%d" % kv for kv in r["picks"][:5]))
    L.append("")
    L.append("Verdict: %s" % r["verdict"])
    note = {"SELECTION ADDS VALUE": "Choosing on past performance beat random choice and the equal-weight mix out of sample.",
            "NO EVIDENCE OF SKILL": "Choosing on past performance did not beat random choice by more than luck allows. The winners' "
                                    "in-sample Sharpe is mostly selection luck.",
            "INCONCLUSIVE": "Better than the typical random pick, but not clearly enough to rule out luck."}[r["verdict"]]
    L.append("  " + note)
    return "\n".join(L)


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        if a.periods_per_year <= 0:
            raise ValueError("--periods-per-year must be positive")
        if a.switch_cost_bps < 0:
            raise ValueError("--switch-cost-bps cannot be negative")
        if a.random < 100:
            raise ValueError("--random must be at least 100")
        names, rows, _labels, warnings = data.load(a.file, a.col, a.date_column)
        res = core.analyse(names, rows, a.train, a.test, a.metric, a.periods_per_year, a.switch_cost_bps, a.random, a.seed)
    except (ValueError, OSError) as exc:
        print("walkforward: error: %s" % exc, file=sys.stderr)
        return 2
    for w in warnings:
        print("walkforward: warning: %s" % w, file=sys.stderr)
    if a.format == "json":
        res["picks"] = [{"variant": k, "windows": v} for k, v in res["picks"]]
        print(json.dumps(res, indent=2))
    else:
        print(render(res))
        print("")
        print(DISCLAIMER)
    return 0
