"""A strategy that earns its edge in calm markets and bleeds in volatile ones. Writes sample.csv."""
import random

rng = random.Random(11)
N = 3000
vol = 0.01
with open("sample.csv", "w") as fh:
    fh.write("ret,turnover,market\n")
    for _ in range(N):
        vol = max(0.004, min(0.04, vol * 0.97 + 0.03 * 0.01 + rng.gauss(0, 0.0015)))
        market = rng.gauss(0.0, vol)
        calm = vol < 0.011
        drift = 0.0015 if calm else -0.0004
        fh.write("%.6f,%.3f,%.6f\n" % (rng.gauss(drift, vol), 0.6, market))
