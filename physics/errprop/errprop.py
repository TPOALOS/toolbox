#!/usr/bin/env python3
"""errprop - the uncertainty of a result from the uncertainties of what was measured.

Give a formula and the measured values with their uncertainties; errprop works out the partial derivatives exactly (by
automatic differentiation, no rounding of steps), adds the contributions in quadrature, says which measurement adds most to
the uncertainty, and rounds the result as lab reports do. A Monte Carlo run can check that the formula is linear enough.
Standard library only.

    errprop "4*pi^2*L/T^2" L=1.20+-0.01 T=2.20+-0.02

Measurements are taken as independent. Exit codes: 0 = done, 2 = usage error or a formula that cannot be evaluated.
"""
import argparse
import ast
import json
import math
import random
import re
import sys

__version__ = "1.0.0"


class Dual:
    """A value with its partial derivatives by each measured quantity."""
    __slots__ = ("v", "d")

    def __init__(self, v, d=None):
        self.v, self.d = float(v), d or {}

    @staticmethod
    def lift(x):
        return x if isinstance(x, Dual) else Dual(x)

    def _comb(self, o, f, dfa, dfb):
        o = Dual.lift(o)
        keys = set(self.d) | set(o.d)
        return Dual(f, {k: dfa * self.d.get(k, 0.0) + dfb * o.d.get(k, 0.0) for k in keys})

    def __add__(self, o):
        o = Dual.lift(o)
        return self._comb(o, self.v + o.v, 1.0, 1.0)

    def __sub__(self, o):
        o = Dual.lift(o)
        return self._comb(o, self.v - o.v, 1.0, -1.0)

    def __mul__(self, o):
        o = Dual.lift(o)
        return self._comb(o, self.v * o.v, o.v, self.v)

    def __truediv__(self, o):
        o = Dual.lift(o)
        if o.v == 0:
            raise ValueError("division by zero")
        return self._comb(o, self.v / o.v, 1.0 / o.v, -self.v / o.v ** 2)

    def __pow__(self, o):
        o = Dual.lift(o)
        if not o.d:                                  # a fixed power: x^n, also for negative x
            n = o.v
            if self.v < 0 and n != int(n):
                raise ValueError("a negative number to a broken power")
            if self.v == 0 and n < 1:
                raise ValueError("0 to the power %g" % n)
            return Dual(self.v ** n, {k: n * self.v ** (n - 1) * dv for k, dv in self.d.items()})
        if self.v <= 0:
            raise ValueError("a power with a measured exponent needs a positive base")
        f = self.v ** o.v
        return self._comb(o, f, o.v * self.v ** (o.v - 1), f * math.log(self.v))

    def __neg__(self):
        return Dual(-self.v, {k: -dv for k, dv in self.d.items()})

    def chain(self, f, df):
        return Dual(f, {k: df * dv for k, dv in self.d.items()})


def _fn(name, f, df, domain=None):
    def apply(x):
        x = Dual.lift(x)
        if domain and not domain(x.v):
            raise ValueError("%s(%g) is not defined" % (name, x.v))
        return x.chain(f(x.v), df(x.v))
    return apply


FUNCTIONS = {
    "sqrt": _fn("sqrt", math.sqrt, lambda v: 0.5 / math.sqrt(v) if v > 0 else math.inf, lambda v: v >= 0),
    "exp": _fn("exp", math.exp, math.exp),
    "ln": _fn("ln", math.log, lambda v: 1 / v, lambda v: v > 0),
    "log": _fn("log", math.log10, lambda v: 1 / (v * math.log(10)), lambda v: v > 0),
    "log10": _fn("log10", math.log10, lambda v: 1 / (v * math.log(10)), lambda v: v > 0),
    "sin": _fn("sin", math.sin, math.cos),
    "cos": _fn("cos", math.cos, lambda v: -math.sin(v)),
    "tan": _fn("tan", math.tan, lambda v: 1 / math.cos(v) ** 2, lambda v: abs(math.cos(v)) > 1e-15),
    "asin": _fn("asin", math.asin, lambda v: 1 / math.sqrt(1 - v * v) if abs(v) < 1 else math.inf, lambda v: -1 <= v <= 1),
    "acos": _fn("acos", math.acos, lambda v: -1 / math.sqrt(1 - v * v) if abs(v) < 1 else -math.inf, lambda v: -1 <= v <= 1),
    "atan": _fn("atan", math.atan, lambda v: 1 / (1 + v * v)),
    "sinh": _fn("sinh", math.sinh, math.cosh),
    "cosh": _fn("cosh", math.cosh, math.sinh),
    "tanh": _fn("tanh", math.tanh, lambda v: 1 - math.tanh(v) ** 2),
    "abs": _fn("abs", abs, lambda v: 1.0 if v >= 0 else -1.0),
}
CONSTANTS = {"pi": math.pi, "e": math.e}


def parse(formula):
    """The formula as a Python expression tree, with ^ as a power. Only numbers, names, + - * / ^ and functions."""
    text = formula.replace("^", "**").replace("×", "*").replace("·", "*").replace("−", "-").replace("π", "pi")
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError as exc:
        raise ValueError("cannot read the formula: %s" % exc.msg)
    for node in ast.walk(tree):
        ok = isinstance(node, (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Name, ast.Load, ast.Call, ast.Add, ast.Sub, ast.Mult,
                               ast.Div, ast.Pow, ast.USub, ast.UAdd)) or (isinstance(node, ast.Constant) and isinstance(node.value, (int, float)))
        if not ok:
            raise ValueError("not allowed in a formula: %s" % type(node).__name__)
        if isinstance(node, ast.Call) and (not isinstance(node.func, ast.Name) or node.func.id not in FUNCTIONS or len(node.args) != 1 or node.keywords):
            raise ValueError("unknown function: %s" % (getattr(node.func, "id", "?")))
    return tree


def names(tree):
    calls = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    return sorted({n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and id(n) not in calls and n.id not in CONSTANTS})


def evaluate(tree, values):
    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant):
            return Dual(n.value)
        if isinstance(n, ast.Name):
            if n.id in values:
                return values[n.id]
            if n.id in CONSTANTS:
                return Dual(CONSTANTS[n.id])
            raise ValueError("no value for %s" % n.id)
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand)
            return -v if isinstance(n.op, ast.USub) else v
        if isinstance(n, ast.Call):
            return FUNCTIONS[n.func.id](ev(n.args[0]))
        a, b = ev(n.left), ev(n.right)
        op = type(n.op)
        return {ast.Add: a.__add__, ast.Sub: a.__sub__, ast.Mult: a.__mul__, ast.Div: a.__truediv__, ast.Pow: a.__pow__}[op](b)
    r = ev(tree)
    if not math.isfinite(r.v):
        raise ValueError("the result is not finite")
    return r


MEASURE = re.compile(r"^\s*([+-]?[\d.]+(?:[eE][+-]?\d+)?)\s*(?:\+/?-|±|\+-)\s*([\d.]+(?:[eE][+-]?\d+)?)\s*(%?)\s*$")
CONCISE = re.compile(r"^\s*([+-]?)(\d*)\.?(\d*)\((\d+)\)\s*$")


def measurement(text):
    """'1.20+-0.01', '1.20±0.01', '1.20±1%', '1.20(1)' or a plain number (no uncertainty) -> (value, sigma)."""
    t = text.replace(",", ".")
    m = MEASURE.match(t)
    if m:
        v, s = float(m.group(1)), float(m.group(2))
        return v, abs(v) * s / 100 if m.group(3) else s
    m = CONCISE.match(t)
    if m and (m.group(2) or m.group(3)):
        sign, whole, frac, unc = m.groups()
        v = float(sign + (whole or "0") + "." + (frac or "0"))
        return v, int(unc) * 10.0 ** -len(frac)
    try:
        return float(t), 0.0
    except ValueError:
        raise ValueError("cannot read %r: write it as 1.20+-0.01, 1.20±0.01, 1.20±1%% or 1.20(1)" % text)


def propagate(formula, measured):
    """measured: {name: (value, sigma)} -> dict with value, sigma, derivatives and the share of each measurement."""
    tree = parse(formula)
    missing = [n for n in names(tree) if n not in measured]
    if missing:
        raise ValueError("no value for %s" % ", ".join(missing))
    duals = {k: Dual(v, {k: 1.0}) for k, (v, s) in measured.items()}
    r = evaluate(tree, duals)
    parts = {k: (r.d.get(k, 0.0) * measured[k][1]) ** 2 for k in measured}
    var = sum(parts.values())
    return {"value": r.v, "sigma": math.sqrt(var), "derivatives": {k: r.d.get(k, 0.0) for k in measured},
            "share": {k: (p / var if var else 0.0) for k, p in parts.items()}}


def monte_carlo(formula, measured, n=20000, seed=1):
    """Mean and standard deviation of the formula over normally distributed measurements."""
    tree = parse(formula)
    rnd = random.Random(seed)
    vals = []
    for _ in range(n):
        try:
            vals.append(evaluate(tree, {k: Dual(rnd.gauss(v, s)) for k, (v, s) in measured.items()}).v)
        except ValueError:
            continue
    if len(vals) < n // 2:
        raise ValueError("the formula is undefined for most draws")
    mean = sum(vals) / len(vals)
    return mean, math.sqrt(sum((x - mean) ** 2 for x in vals) / (len(vals) - 1)), len(vals)


def round_result(value, sigma):
    """As the Particle Data Group rounds: the first three digits of the uncertainty 100-354 keep two significant
    digits, 355-949 one, 950-999 become 1000 with two. The value is rounded to the same place. -> (value text, sigma text)."""
    if sigma <= 0 or not math.isfinite(sigma):
        return "%.6g" % value, "0"
    exp = math.floor(math.log10(sigma))
    first3 = int(round(sigma / 10 ** (exp - 2)))
    if first3 >= 950:                                 # 0.0951 becomes 0.10
        exp, digits = exp + 1, 2
    else:
        digits = 2 if first3 < 355 else 1
    place = exp - digits + 1
    s = round(sigma / 10 ** place) * 10 ** place
    decimals = max(0, -place)
    return "%.*f" % (decimals, round(value / 10 ** place) * 10 ** place), "%.*f" % (decimals, s)


def latex(name, value, sigma, unit=None):
    v, s = round_result(value, sigma)
    unit_tex = "\\,\\mathrm{%s}" % unit.replace(" ", "\\,") if unit else ""
    return "%s = (%s \\pm %s)%s" % (name, v, s, unit_tex)


def main(argv=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="errprop", description="The uncertainty of a result from the uncertainties of the measurements.",
                                 epilog='example: errprop "4*pi^2*L/T^2" L=1.20+-0.01 T=2.20+-0.02 --name g --unit "m/s^2"')
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("formula", help="the formula, with ^ or ** for powers; functions sqrt, exp, ln, log, sin, cos, tan, asin, acos, atan")
    ap.add_argument("values", nargs="*", help="NAME=VALUE+-SIGMA for each measured quantity (also ±, %% or 1.20(1))")
    ap.add_argument("--name", default="f", help="the name of the result, for the output")
    ap.add_argument("--unit", help="the unit of the result, for the output")
    ap.add_argument("--mc", type=int, metavar="N", nargs="?", const=20000, help="also check with N Monte Carlo draws (default 20000)")
    ap.add_argument("--latex", action="store_true", help="also print a line for LaTeX")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        measured = {}
        for item in a.values:
            name, eq, text = item.partition("=")
            if not eq or not name.strip().isidentifier():
                raise ValueError("write each measurement as NAME=VALUE+-SIGMA, not %r" % item)
            measured[name.strip()] = measurement(text)
        r = propagate(a.formula, measured)
        mc = monte_carlo(a.formula, measured, a.mc) if a.mc else None
    except ValueError as exc:
        sys.stderr.write("errprop: error: %s\n" % exc)
        return 2
    v, s = round_result(r["value"], r["sigma"])
    if a.json:
        r.update(rounded={"value": v, "sigma": s})
        if mc:
            r["monte_carlo"] = {"mean": mc[0], "sigma": mc[1], "draws": mc[2]}
        out.write(json.dumps(r, indent=1) + "\n")
        return 0
    unit = " " + a.unit if a.unit else ""
    out.write("%s = %s ± %s%s   (relative %s)\n" % (a.name, v, s, unit, "%.2g%%" % (100 * r["sigma"] / abs(r["value"])) if r["value"] else "-"))
    for k in sorted(r["share"], key=lambda k: -r["share"][k]):
        if measured[k][1]:
            out.write("  %-8s %5.1f%% of the variance   d%s/d%s = %.6g\n" % (k, 100 * r["share"][k], a.name, k, r["derivatives"][k]))
    if mc:
        mv, ms = round_result(mc[0], mc[1])
        out.write("Monte Carlo (%d draws): %s ± %s\n" % (mc[2], mv, ms))
        if r["sigma"] and abs(mc[1] - r["sigma"]) / r["sigma"] > 0.1:
            out.write("  the two differ by more than 10%: the formula is not linear enough over the uncertainties; prefer the Monte Carlo value\n")
    if a.latex:
        out.write(latex(a.name, r["value"], r["sigma"], a.unit) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
