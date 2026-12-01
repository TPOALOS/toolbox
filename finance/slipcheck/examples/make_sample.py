"""Write fills.csv: 400 fills whose true cost is about 4 bps plus 3 bps of fees, rising with size."""
import random

rng = random.Random(3)
with open("fills.csv", "w") as fh:
    fh.write("symbol,side,qty,ref_price,price,fee\n")
    for _ in range(400):
        sym = rng.choice(["AAA", "BBB", "CCC"])
        side = rng.choice(["buy", "sell"])
        qty = rng.choice([10, 50, 100, 500, 2000])
        ref = rng.uniform(20, 200)
        cost_bps = rng.gauss(2.0 + qty / 1000.0, 3.0)
        sign = 1 if side == "buy" else -1
        price = ref * (1 + sign * cost_bps / 1e4)
        fee = qty * price * 3.0 / 1e4
        fh.write("%s,%s,%d,%.4f,%.4f,%.4f\n" % (sym, side, qty, ref, price, fee))
