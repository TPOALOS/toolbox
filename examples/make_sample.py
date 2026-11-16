"""Write bad.csv: clean random-walk daily bars with seven planted defects."""
import datetime
import random

rng = random.Random(5)
start = datetime.date(2024, 1, 1)
rows = []
price = 100.0
d = start
while len(rows) < 120:
    if d.weekday() < 5:
        o = price
        c = o * (1 + rng.gauss(0, 0.01))
        h = max(o, c) * (1 + abs(rng.gauss(0, 0.003)))
        l = min(o, c) * (1 - abs(rng.gauss(0, 0.003)))
        rows.append([d.isoformat(), o, h, l, c, rng.randint(1000, 5000)])
        price = c
    d += datetime.timedelta(days=1)

rows[10][2] = rows[10][3] * 0.9          # high below low
rows[20][0] = rows[19][0]                # duplicate date
del rows[40:48]                          # eight missing days
for r in rows[60:]:                      # unadjusted 2:1 split
    for k in (1, 2, 3, 4):
        r[k] /= 2
rows[80][4] *= 1.4                       # bad tick spike
rows[81][4] = rows[79][4]
for r in rows[95:102]:                   # stale close
    r[4] = rows[95][4]

with open("bad.csv", "w") as fh:
    fh.write("date,open,high,low,close,volume\n")
    for r in rows:
        fh.write("%s,%.4f,%.4f,%.4f,%.4f,%d\n" % tuple(r))
