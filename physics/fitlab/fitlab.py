#!/usr/bin/env python3
"""fitlab - fit a line or a curve to measured data, with the uncertainties of the parameters.

Reads a CSV file, fits a model by least squares (weighted by the uncertainties of y when there are any), and reports the
parameters with their uncertainties, chi-squared and its probability, and R squared. Can draw the data and the fit as an SVG.

Models: linear (a + b x), proportional (b x), poly2 ... poly5, exp (a e^(b x)), power (a x^b).
Linear models are solved with a QR decomposition, exp and power with Levenberg-Marquardt. Standard library only.
Exit codes: 0 = done, 1 = the fit did not converge, 2 = usage error or unusable data.
"""
import argparse
import csv
import json
import math
import sys

__version__ = "1.0.0"


# ---------------------------------------------------------------- linear algebra

def qr_solve(A, b):
    """Least squares for A x = b by Householder QR. -> (x, R) with R upper triangular (p x p)."""
    m, p = len(A), len(A[0])
    A = [row[:] for row in A]
    b = b[:]
    for k in range(p):
        norm = math.sqrt(sum(A[i][k] ** 2 for i in range(k, m)))
        if norm == 0:
            raise ValueError("the model cannot be fitted to these x values (they do not tell its parameters apart)")
        alpha = -norm if A[k][k] > 0 else norm
        v = [0.0] * m
        v[k] = A[k][k] - alpha
        for i in range(k + 1, m):
            v[i] = A[i][k]
        vv = sum(x * x for x in v[k:])
        if vv == 0:
            continue
        for j in range(k, p):
            s = sum(v[i] * A[i][j] for i in range(k, m)) * 2 / vv
            for i in range(k, m):
                A[i][j] -= s * v[i]
        s = sum(v[i] * b[i] for i in range(k, m)) * 2 / vv
        for i in range(k, m):
            b[i] -= s * v[i]
    R = [[A[i][j] if j >= i else 0.0 for j in range(p)] for i in range(p)]
    if any(abs(R[i][i]) < 1e-12 * max(abs(R[0][0]), 1e-300) for i in range(p)):
        raise ValueError("the model cannot be fitted to these x values (they do not tell its parameters apart)")
    x = [0.0] * p
    for i in reversed(range(p)):
        x[i] = (b[i] - sum(R[i][j] * x[j] for j in range(i + 1, p))) / R[i][i]
    return x, R


def covariance_from_r(R):
    """(R^T R)^-1 = R^-1 R^-T."""
    p = len(R)
    inv = [[0.0] * p for _ in range(p)]
    for i in range(p):
        inv[i][i] = 1 / R[i][i]
        for j in range(i + 1, p):
            inv[i][j] = -sum(inv[i][k] * R[k][j] for k in range(i, j)) / R[j][j]
    return [[sum(inv[i][k] * inv[j][k] for k in range(p)) for j in range(p)] for i in range(p)]


def solve(M, v):
    """Gaussian elimination with pivoting for a small square system."""
    n = len(M)
    A = [M[i][:] + [v[i]] for i in range(n)]
    for c in range(n):
        piv = max(range(c, n), key=lambda r: abs(A[r][c]))
        if abs(A[piv][c]) < 1e-300:
            raise ValueError("singular")
        A[c], A[piv] = A[piv], A[c]
        for r in range(c + 1, n):
            f = A[r][c] / A[c][c]
            for k in range(c, n + 1):
                A[r][k] -= f * A[c][k]
    x = [0.0] * n
    for i in reversed(range(n)):
        x[i] = (A[i][n] - sum(A[i][k] * x[k] for k in range(i + 1, n))) / A[i][i]
    return x


def invert(M):
    n = len(M)
    cols = [solve(M, [1.0 if i == j else 0.0 for i in range(n)]) for j in range(n)]
    return [[cols[j][i] for j in range(n)] for i in range(n)]


# ---------------------------------------------------------------- models

class Model:
    def __init__(self, name, params, formula, f, grad=None, basis=None, start=None):
        self.name, self.params, self.formula, self.f, self.grad, self.basis, self.start = name, params, formula, f, grad, basis, start

    @property
    def linear(self):
        return self.basis is not None


def poly(n):
    names = ["c%d" % k for k in range(n + 1)]
    return Model("poly%d" % n, names, " + ".join(["c0"] + ["c%d x%s" % (k, "" if k == 1 else "^%d" % k) for k in range(1, n + 1)]),
                 lambda x, c: sum(ck * x ** k for k, ck in enumerate(c)), basis=lambda x: [x ** k for k in range(n + 1)])


def _start_exp(x, y, s):
    if any(v <= 0 for v in y):
        raise ValueError("the exp model needs y > 0 to find its starting values")
    lin, _ = weighted_linear([[1.0, xi] for xi in x], [math.log(v) for v in y], [si / yi for si, yi in zip(s, y)])
    return [math.exp(lin[0]), lin[1]]


def _start_power(x, y, s):
    if any(v <= 0 for v in x) or any(v <= 0 for v in y):
        raise ValueError("the power model needs x > 0 and y > 0")
    lin, _ = weighted_linear([[1.0, math.log(xi)] for xi in x], [math.log(v) for v in y], [si / yi for si, yi in zip(s, y)])
    return [math.exp(lin[0]), lin[1]]


MODELS = {
    "linear": Model("linear", ["a", "b"], "a + b x", lambda x, p: p[0] + p[1] * x, basis=lambda x: [1.0, x]),
    "proportional": Model("proportional", ["b"], "b x", lambda x, p: p[0] * x, basis=lambda x: [x]),
    "exp": Model("exp", ["a", "b"], "a e^(b x)", lambda x, p: p[0] * math.exp(p[1] * x),
                 grad=lambda x, p: [math.exp(p[1] * x), p[0] * x * math.exp(p[1] * x)], start=_start_exp),
    "power": Model("power", ["a", "b"], "a x^b", lambda x, p: p[0] * x ** p[1],
                   grad=lambda x, p: [x ** p[1], p[0] * x ** p[1] * math.log(x)], start=_start_power),
}
for _n in range(2, 6):
    MODELS["poly%d" % _n] = poly(_n)
MODELS["quadratic"] = MODELS["poly2"]


def weighted_linear(rows, y, s):
    A = [[v / si for v in row] for row, si in zip(rows, s)]
    b = [yi / si for yi, si in zip(y, s)]
    p, R = qr_solve(A, b)
    return p, covariance_from_r(R)


def levenberg_marquardt(model, x, y, s, p, iterations=200):
    def chi2(q):
        try:
            return sum(((yi - model.f(xi, q)) / si) ** 2 for xi, yi, si in zip(x, y, s))
        except (OverflowError, ValueError, ZeroDivisionError):
            return math.inf
    lam, c = 1e-3, chi2(p)
    for _ in range(iterations):
        J = [[g / si for g in model.grad(xi, p)] for xi, si in zip(x, s)]
        r = [(yi - model.f(xi, p)) / si for xi, yi, si in zip(x, y, s)]
        n = len(p)
        JTJ = [[sum(row[i] * row[j] for row in J) for j in range(n)] for i in range(n)]
        JTr = [sum(row[i] * ri for row, ri in zip(J, r)) for i in range(n)]
        while True:
            M = [[JTJ[i][j] * (1 + lam if i == j else 1) for j in range(n)] for i in range(n)]
            try:
                step = solve(M, JTr)
            except ValueError:
                lam *= 10
                if lam > 1e12:
                    raise ValueError("the fit did not converge")
                continue
            q = [a + b for a, b in zip(p, step)]
            cq = chi2(q)
            if cq < c:
                done = abs(c - cq) <= 1e-12 * max(c, 1e-300) or max(abs(st) / (abs(a) + 1e-300) for st, a in zip(step, p)) < 1e-12
                p, c, lam = q, cq, max(lam / 10, 1e-12)
                break
            lam *= 10
            if lam > 1e12:
                return p, invert(JTJ)
        if done:
            break
    J = [[g / si for g in model.grad(xi, p)] for xi, si in zip(x, s)]
    JTJ = [[sum(row[i] * row[j] for row in J) for j in range(len(p))] for i in range(len(p))]
    return p, invert(JTJ)


def chi2_probability(chi2, dof):
    """The chance of a chi-squared at least this large if the model and the uncertainties are right: Q(dof/2, chi2/2)."""
    if dof <= 0:
        return float("nan")
    a, x = dof / 2.0, chi2 / 2.0
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:                                   # series for the lower part
        term = total = 1.0 / a
        n = a
        for _ in range(1000):
            n += 1
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return max(0.0, 1 - total * math.exp(-x + a * math.log(x) - gln))
    b, c, d = x + 1 - a, 1 / 1e-300, 1 / (x + 1 - a)  # continued fraction for the upper part
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-15:
            break
    return min(1.0, math.exp(-x + a * math.log(x) - gln) * h)


def fit(model, x, y, sy=None):
    n, p = len(x), len(model.params)
    if n < p:
        raise ValueError("%d point(s) for %d parameter(s)" % (n, p))
    weighted = sy is not None
    s = sy if weighted else [1.0] * n
    if weighted and any(v <= 0 for v in s):
        raise ValueError("uncertainties of y must be positive")
    if model.linear:
        params, cov = weighted_linear([model.basis(xi) for xi in x], y, s)
    else:
        params, cov = levenberg_marquardt(model, x, y, s, model.start(x, y, s))
    resid = [yi - model.f(xi, params) for xi, yi in zip(x, y)]
    chi2 = sum((r / si) ** 2 for r, si in zip(resid, s))
    dof = n - p
    if not weighted and dof > 0:                       # no uncertainties: take them from the scatter
        cov = [[c * chi2 / dof for c in row] for row in cov]
    mean = sum(y) / n
    sst = sum((yi - mean) ** 2 for yi in y)
    out = {"model": model.name, "formula": model.formula, "n": n, "dof": dof,
           "params": {k: params[i] for i, k in enumerate(model.params)},
           "errors": {k: math.sqrt(max(cov[i][i], 0.0)) for i, k in enumerate(model.params)},
           "correlation": {"%s,%s" % (model.params[i], model.params[j]): cov[i][j] / math.sqrt(cov[i][i] * cov[j][j]) if cov[i][i] > 0 and cov[j][j] > 0 else 0.0
                           for i in range(p) for j in range(i + 1, p)},
           "r2": 1 - sum(r * r for r in resid) / sst if sst > 0 else 1.0, "weighted": weighted}
    if weighted:
        out.update(chi2=chi2, chi2_dof=chi2 / dof if dof else float("nan"), p_value=chi2_probability(chi2, dof))
    return out, params


# ---------------------------------------------------------------- input and output

def read(path, xcol, ycol, ecol):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        first = fh.readline()
        fh.seek(0)
        # the header line has no decimal commas, so it tells the separator
        delim = max(",;\t", key=first.count) if any(d in first for d in ",;\t") else ","
        rows = [r for r in csv.reader(fh, delimiter=delim) if any(c.strip() for c in r)]
    if len(rows) < 2:
        raise ValueError("%s has no data rows" % path)
    head = [h.strip() for h in rows[0]]

    def col(spec):
        if spec is None:
            return None
        if spec in head:
            return head.index(spec)
        if spec.isdigit() and 1 <= int(spec) <= len(head):
            return int(spec) - 1
        raise ValueError("no column %r (columns: %s)" % (spec, ", ".join(head)))
    ix, iy, ie = col(xcol), col(ycol), col(ecol)
    x, y, e = [], [], []
    for n, r in enumerate(rows[1:], 2):
        try:
            vals = [float(r[i].strip().replace(",", ".")) if delim == ";" else float(r[i]) for i in (ix, iy) + ((ie,) if ie is not None else ())]
        except (ValueError, IndexError):
            if all(not c.strip() for c in r):
                continue
            raise ValueError("line %d: not a number in the chosen columns" % n)
        x.append(vals[0])
        y.append(vals[1])
        if ie is not None:
            e.append(vals[2])
    return head[ix], head[iy], x, y, (e if ie is not None else None)


def round_pair(value, sigma):
    """Rounds as the Particle Data Group does (see errprop)."""
    if not sigma or not math.isfinite(sigma):
        return "%.6g" % value, "0"
    exp = math.floor(math.log10(sigma))
    first3 = int(round(sigma / 10 ** (exp - 2)))
    if first3 >= 950:
        exp, digits = exp + 1, 2
    else:
        digits = 2 if first3 < 355 else 1
    place = exp - digits + 1
    decimals = max(0, -place)
    return "%.*f" % (decimals, round(value / 10 ** place) * 10 ** place), "%.*f" % (decimals, round(sigma / 10 ** place) * 10 ** place)


def nice_ticks(lo, hi, n=5):
    if hi <= lo:
        hi = lo + 1
    raw = (hi - lo) / n
    mag = 10 ** math.floor(math.log10(raw))
    step = min((m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw), default=10 * mag)
    start = math.ceil(lo / step) * step
    ticks, t = [], start
    while t <= hi + step * 1e-9:
        ticks.append(round(t, 12))
        t += step
    return ticks


def svg(model, params, x, y, e, xname, yname, info):
    W, H, L, Rm, Tm, B = 680, 440, 70, 20, 30, 50
    xs = sorted(x)
    curve_x = [xs[0] + (xs[-1] - xs[0]) * i / 199 for i in range(200)]
    curve = []
    for cx in curve_x:
        try:
            curve.append((cx, model.f(cx, params)))
        except (ValueError, OverflowError, ZeroDivisionError):
            pass
    ylo = min([yi - (ei if e else 0) for yi, ei in zip(y, e or [0] * len(y))] + [c[1] for c in curve])
    yhi = max([yi + (ei if e else 0) for yi, ei in zip(y, e or [0] * len(y))] + [c[1] for c in curve])
    pad = (yhi - ylo) * 0.06 or 1
    ylo, yhi = ylo - pad, yhi + pad
    xpad = (xs[-1] - xs[0]) * 0.04 or 1
    xlo, xhi = xs[0] - xpad, xs[-1] + xpad
    X = lambda v: L + (v - xlo) / (xhi - xlo) * (W - L - Rm)
    Y = lambda v: H - B - (v - ylo) / (yhi - ylo) * (H - B - Tm)
    esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="Helvetica, Arial, sans-serif" font-size="12">' % (W, H, W, H),
           '<rect width="100%" height="100%" fill="white"/>']
    for t in nice_ticks(xlo, xhi):
        out.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#eee"/><text x="%.1f" y="%d" text-anchor="middle" fill="#555">%s</text>' % (X(t), Tm, X(t), H - B, X(t), H - B + 18, "%g" % t))
    for t in nice_ticks(ylo, yhi):
        out.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#eee"/><text x="%d" y="%.1f" text-anchor="end" fill="#555">%s</text>' % (L, Y(t), W - Rm, Y(t), L - 6, Y(t) + 4, "%g" % t))
    out.append('<rect x="%d" y="%d" width="%d" height="%d" fill="none" stroke="#999"/>' % (L, Tm, W - L - Rm, H - B - Tm))
    out.append('<polyline fill="none" stroke="#c0392b" stroke-width="2" points="%s"/>' % " ".join("%.1f,%.1f" % (X(a), Y(b)) for a, b in curve))
    for i, (xi, yi) in enumerate(zip(x, y)):
        if e:
            out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#2c3e50"/>' % (X(xi), Y(yi - e[i]), X(xi), Y(yi + e[i])))
        out.append('<circle cx="%.1f" cy="%.1f" r="3.5" fill="#2c3e50"/>' % (X(xi), Y(yi)))
    out.append('<text x="%d" y="%d" text-anchor="middle" fill="#222">%s</text>' % ((L + W - Rm) // 2, H - 10, esc(xname)))
    out.append('<text x="16" y="%d" text-anchor="middle" fill="#222" transform="rotate(-90 16 %d)">%s</text>' % ((Tm + H - B) // 2, (Tm + H - B) // 2, esc(yname)))
    out.append('<text x="%d" y="%d" fill="#c0392b">%s</text>' % (L + 8, Tm + 16, esc(info)))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="fitlab", description="Fit a line or a curve to measured data, with the uncertainties of the parameters.",
                                 epilog="example: fitlab data.csv --x t --y v --yerr dv --model linear --plot fit.svg")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("file", help="a CSV file with a header line")
    ap.add_argument("--x", required=True, help="the column of x (name or number)")
    ap.add_argument("--y", required=True, help="the column of y")
    ap.add_argument("--yerr", help="the column with the uncertainty of each y")
    ap.add_argument("--sigma", type=float, help="one uncertainty for every y, instead of --yerr")
    ap.add_argument("--model", default="linear", choices=sorted(MODELS), help="default: linear")
    ap.add_argument("--plot", metavar="FILE.svg", help="draw the data and the fit")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.yerr and a.sigma:
            raise ValueError("give --yerr or --sigma, not both")
        xname, yname, x, y, e = read(a.file, a.x, a.y, a.yerr)
        if a.sigma is not None:
            if a.sigma <= 0:
                raise ValueError("--sigma must be positive")
            e = [a.sigma] * len(x)
        model = MODELS[a.model]
        r, params = fit(model, x, y, e)
    except OSError as exc:
        sys.stderr.write("fitlab: error: %s\n" % exc)
        return 2
    except ValueError as exc:
        sys.stderr.write("fitlab: error: %s\n" % exc)
        return 1 if "converge" in str(exc) else 2
    if a.plot:
        with open(a.plot, "w", encoding="utf-8") as fh:
            values = ", ".join("%s = %s \u00b1 %s" % ((k,) + round_pair(r["params"][k], r["errors"][k])) for k in model.params)
            fh.write(svg(model, params, x, y, e, xname, yname, "%s = %s:  %s" % (yname, model.formula.replace("x", xname), values)))
    if a.json:
        out.write(json.dumps(r, indent=1, allow_nan=False, default=str) + "\n")
        return 0
    out.write("%s = %s    (%d points, %s)\n" % (yname, model.formula.replace("x", xname), r["n"], "weighted by the uncertainties" if r["weighted"] else "no uncertainties given: errors from the scatter"))
    for k in model.params:
        v, s = round_pair(r["params"][k], r["errors"][k])
        out.write("  %-4s = %s ± %s\n" % (k, v, s))
    if r["weighted"]:
        out.write("chi2 = %.4g for %d degrees of freedom, chi2/dof = %.3g, probability %.3g\n" % (r["chi2"], r["dof"], r["chi2_dof"], r["p_value"]))
        if r["p_value"] < 0.01:
            out.write("  the points scatter more than their uncertainties allow: the model, or the uncertainties, may be wrong\n")
        elif r["p_value"] > 0.99:
            out.write("  the points scatter much less than their uncertainties: the uncertainties may be too large\n")
    out.write("R^2 = %.6f\n" % r["r2"])
    strong = [k for k, c in r["correlation"].items() if abs(c) > 0.9]
    if strong:
        out.write("strongly correlated: %s (quote them together, or move x so that it starts near 0)\n" % ", ".join(k.replace(",", " and ") for k in strong))
    if a.plot:
        out.write("drawn to %s\n" % a.plot)
    return 0


if __name__ == "__main__":
    sys.exit(main())
