"""Command line interface."""
import argparse
import json
import sys

from . import DISCLAIMER, __version__, core


def build_parser():
    ap = argparse.ArgumentParser(prog="slipcheck", description="Measure real fill costs and compare them with your backtest's assumption.")
    ap.add_argument("--version", action="version", version="slipcheck " + __version__)
    ap.add_argument("file", help="fills CSV with side, qty, price and a reference price (ref_price); optional fee, symbol")
    ap.add_argument("--assumed-bps", type=float, help="cost per fill your backtest assumed, in bps; enables the verdict")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--bootstrap", type=int, default=2000, help="bootstrap resamples for the interval (default 2000)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    return ap


def render(r):
    s, a = r["slippage_bps"], r["all_in_bps"]
    L = ["%d fills" % r["fills"], ""]
    L.append("                    mean   median      p90      p95")
    L.append("  slippage (bps)  %6.2f   %6.2f   %6.2f   %6.2f" % (s["mean"], s["median"], s["p90"], s["p95"]))
    if r["fees_included"]:
        L.append("  fees (bps)      %6.2f" % r["fee_bps_mean"])
    else:
        L.append("  fees            not in the file (costs below are slippage only)")
    L.append("  all-in (bps)    %6.2f   %6.2f   %6.2f   %6.2f" % (a["mean"], a["median"], a["p90"], a["p95"]))
    L.append("")
    L.append("  95%% interval for the mean all-in cost   %.2f .. %.2f bps" % tuple(r["ci95_bps"]))
    L.append("  notional-weighted all-in cost           %.2f bps" % r["notional_weighted_cost_bps"])
    L.append("  fills with price improvement            %.0f%%" % (r["price_improved_share"] * 100))
    L.append("")
    L.append("  by side: " + ", ".join("%s %.2f bps (n=%d)" % (k, v["mean_cost_bps"], v["n"]) for k, v in sorted(r["by_side"].items())))
    if r["size"]:
        L.append("  by size: " + ", ".join("%s %.2f bps (n=%d)" % (b["bucket"], b["mean_cost_bps"], b["n"]) for b in r["size"]["buckets"]))
        if r["size"]["size_dependent"]:
            L.append("           large fills cost %.2f bps more than small ones: size matters (market impact?)" % r["size"]["diff_bps"])
    if "by_symbol" in r:
        top = sorted(r["by_symbol"].items(), key=lambda kv: -kv[1]["n"])[:10]
        L.append("  by symbol: " + ", ".join("%s %.2f bps (n=%d)" % (k, v["mean_cost_bps"], v["n"]) for k, v in top))
    L.append("")
    if r["assumed_bps"] is not None:
        v = r["verdict"]
        msg = {"optimistic": "your backtest assumed LESS than the measured cost: its results are too good",
               "conservative": "your backtest assumed MORE than the measured cost",
               "consistent": "the assumption is inside the measured interval"}[v]
        L.append("Backtest assumed %.2f bps per fill: %s." % (r["assumed_bps"], v.upper()))
        L.append("  " + msg)
        L.append("")
    L.append("Use --cost-bps %.1f in costmap and edgelab (cost per unit of turnover, one fill = one-way)." % r["suggested_cost_bps"])
    return "\n".join(L)


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        if a.bootstrap < 100:
            raise ValueError("--bootstrap must be at least 100")
        if a.assumed_bps is not None and a.assumed_bps < 0:
            raise ValueError("--assumed-bps must be >= 0")
        res = core.analyse(core.load(a.file), a.assumed_bps, a.seed, a.bootstrap)
    except (ValueError, OSError) as exc:
        print("slipcheck: error: %s" % exc, file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(render(res))
        print("")
        print("Costs are measured against your reference price; a poor reference (stale quote, wrong timestamp) biases them.")
        print(DISCLAIMER)
    return 1 if res.get("verdict") == "optimistic" else 0
