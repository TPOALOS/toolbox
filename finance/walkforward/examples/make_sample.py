"""Write two sample files of 40 strategy variants over 1500 days.

noise.csv: no variant has an edge; one of them still looks great in hindsight.
skill.csv: a few variants carry a persistent edge, so picking on the past should work.
"""
import random


def write(path, edges, seed):
    rng = random.Random(seed)
    names = ["v%02d" % i for i in range(40)]
    with open(path, "w") as fh:
        fh.write("day," + ",".join(names) + "\n")
        for t in range(1500):
            common = rng.gauss(0, 0.006)
            row = [common + rng.gauss(edges.get(i, 0.0), 0.009) for i in range(40)]
            fh.write("%d,%s\n" % (t, ",".join("%.6f" % v for v in row)))


write("noise.csv", {}, 1)
write("skill.csv", {3: 0.0009, 17: 0.0008, 29: 0.0007}, 2)
