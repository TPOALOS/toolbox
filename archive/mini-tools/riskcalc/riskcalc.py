#!/usr/bin/env python3
"""riskcalc - position size calculator based on how much you are willing to lose.

Stdlib only. Long or short is inferred from stop vs entry.
Fees are charged per side (entry and exit) as a percent of notional.
Not financial advice; it only does arithmetic.
"""
import argparse
import json
import sys


def calculate(balance, risk_pct, entry, stop, target=None, fee_pct=0.1):
    if min(balance, risk_pct, entry, stop) <= 0:
        raise ValueError("balance, risk_pct, entry and stop must be positive")
    if risk_pct > 100:
        raise ValueError("risk_pct cannot exceed 100")
    if entry == stop:
        raise ValueError("entry and stop must differ")
    if fee_pct < 0:
        raise ValueError("fee_pct cannot be negative")

    side = "long" if stop < entry else "short"
    if target is not None:
        if target <= 0:
            raise ValueError("target must be positive")
        if (side == "long" and target <= entry) or (side == "short" and target >= entry):
            raise ValueError(f"target is on the wrong side of entry for a {side}")

    risk_amount = balance * risk_pct / 100
    fee_rate = fee_pct / 100
    # loss per unit if stopped out: price move plus fees on entry and exit notional
    loss_per_unit = abs(entry - stop) + (entry + stop) * fee_rate
    size = risk_amount / loss_per_unit
    position_value = size * entry

    result = {
        "side": side,
        "risk_amount": round(risk_amount, 2),
        "size": size,
        "position_value": round(position_value, 2),
        "leverage_needed": round(position_value / balance, 2),
        "stop_distance_pct": round(abs(entry - stop) / entry * 100, 2),
    }
    if target is not None:
        gain_per_unit = abs(target - entry) - (entry + target) * fee_rate
        result["reward_amount"] = round(gain_per_unit * size, 2)
        result["reward_risk"] = round(gain_per_unit / loss_per_unit, 2)
        result["breakeven_win_rate_pct"] = (
            round(100 / (1 + result["reward_risk"]), 1) if result["reward_risk"] > 0 else None
        )
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="Risk-based position size calculator.")
    ap.add_argument("--balance", type=float, required=True)
    ap.add_argument("--risk-pct", type=float, required=True, help="percent of balance to risk")
    ap.add_argument("--entry", type=float, required=True)
    ap.add_argument("--stop", type=float, required=True)
    ap.add_argument("--target", type=float)
    ap.add_argument("--fee-pct", type=float, default=0.1, help="fee per side, percent (default 0.1)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        res = calculate(args.balance, args.risk_pct, args.entry, args.stop, args.target, args.fee_pct)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
        return 0

    print(f"Side:            {res['side']}")
    print(f"Risk amount:     {res['risk_amount']}")
    print(f"Size (units):    {res['size']:.6g}")
    print(f"Position value:  {res['position_value']}  ({res['leverage_needed']}x of balance)")
    print(f"Stop distance:   {res['stop_distance_pct']}%")
    if "reward_risk" in res:
        print(f"Reward:          {res['reward_amount']}")
        print(f"Reward/Risk:     {res['reward_risk']}")
        if res["breakeven_win_rate_pct"] is not None:
            print(f"Break-even win rate: {res['breakeven_win_rate_pct']}%")
    if res["leverage_needed"] > 1:
        print("\nNote: position value exceeds balance; this needs leverage.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
