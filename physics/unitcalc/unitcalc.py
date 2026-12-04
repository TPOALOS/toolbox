#!/usr/bin/env python3
"""unitcalc - a calculator that knows units: converts, checks dimensions, and has the constants of physics.

    unitcalc "72 km/h * 3 min in m"          ->  3600 m
    unitcalc "0.5 * 2 kg * (3 m/s)^2"        ->  9 J  (energy)
    unitcalc "5 N + 3 kg"                    ->  error: cannot add force and mass

Units written side by side are multiplied before a division: J/kg K means J/(kg K). h is the hour, so the Planck constant
is `planck`; g is the gram, so standard gravity is `g0`. Constants are CODATA 2022. Standard library only.
Exit codes: 0 = done, 2 = usage error, unknown unit or a mismatch of dimensions.
"""
import argparse
import json
import math
import re
import sys

__version__ = "1.0.0"

BASE = ("m", "kg", "s", "A", "K", "mol", "cd")


def dims(**k):
    return tuple(k.get(b, 0) for b in BASE)


NONE = dims()
# name -> (factor to SI, dimensions, takes prefixes)
UNITS = {}


def unit(names, factor, d, prefix=True):
    for n in names.split():
        UNITS[n] = (factor, d, prefix)


unit("m", 1, dims(m=1))
unit("g", 1e-3, dims(kg=1))
unit("s", 1, dims(s=1))
unit("A", 1, dims(A=1))
unit("K", 1, dims(K=1))
unit("mol", 1, dims(mol=1))
unit("cd", 1, dims(cd=1))
unit("Hz Bq", 1, dims(s=-1))
unit("N", 1, dims(kg=1, m=1, s=-2))
unit("Pa", 1, dims(kg=1, m=-1, s=-2))
unit("J", 1, dims(kg=1, m=2, s=-2))
unit("W", 1, dims(kg=1, m=2, s=-3))
unit("C", 1, dims(A=1, s=1))
unit("V", 1, dims(kg=1, m=2, s=-3, A=-1))
unit("F", 1, dims(kg=-1, m=-2, s=4, A=2))
unit("ohm Ω Ω", 1, dims(kg=1, m=2, s=-3, A=-2))
unit("S", 1, dims(kg=-1, m=-2, s=3, A=2))
unit("Wb", 1, dims(kg=1, m=2, s=-2, A=-1))
unit("T", 1, dims(kg=1, s=-2, A=-1))
unit("H", 1, dims(kg=1, m=2, s=-2, A=-2))
unit("lm", 1, dims(cd=1))
unit("lx", 1, dims(cd=1, m=-2))
unit("Gy Sv", 1, dims(m=2, s=-2))
unit("kat", 1, dims(mol=1, s=-1))
unit("L l", 1e-3, dims(m=3))
unit("t", 1e3, dims(kg=1))
unit("eV", 1.602176634e-19, dims(kg=1, m=2, s=-2))
unit("bar", 1e5, dims(kg=1, m=-1, s=-2))
unit("cal", 4.184, dims(kg=1, m=2, s=-2))
unit("Wh", 3600, dims(kg=1, m=2, s=-3 + 1))
unit("Da", 1.66053906892e-27, dims(kg=1))
unit("min", 60, dims(s=1), False)
unit("h hr", 3600, dims(s=1), False)
unit("day", 86400, dims(s=1), False)
unit("yr", 365.25 * 86400, dims(s=1), False)
unit("u", 1.66053906892e-27, dims(kg=1), False)
unit("atm", 101325, dims(kg=1, m=-1, s=-2), False)
unit("Torr", 101325 / 760, dims(kg=1, m=-1, s=-2), False)
unit("mmHg", 133.322387415, dims(kg=1, m=-1, s=-2), False)
unit("psi", 6894.757293168361, dims(kg=1, m=-1, s=-2), False)
unit("au", 149597870700, dims(m=1), False)
unit("ly", 9460730472580800, dims(m=1), False)
unit("pc", 3.0856775814913673e16, dims(m=1), False)
unit("angstrom Å", 1e-10, dims(m=1), False)
unit("inch", 0.0254, dims(m=1), False)
unit("ft", 0.3048, dims(m=1), False)
unit("yd", 0.9144, dims(m=1), False)
unit("mi", 1609.344, dims(m=1), False)
unit("nmi", 1852, dims(m=1), False)
unit("lb", 0.45359237, dims(kg=1), False)
unit("oz", 0.028349523125, dims(kg=1), False)
unit("mph", 1609.344 / 3600, dims(m=1, s=-1), False)
unit("kn knot", 1852 / 3600, dims(m=1, s=-1), False)
unit("rad", 1, NONE, False)
unit("deg °", math.pi / 180, NONE, False)
unit("rpm", 1 / 60, dims(s=-1), False)
unit("percent %", 0.01, NONE, False)

PREFIXES = {"Q": 1e30, "R": 1e27, "Y": 1e24, "Z": 1e21, "E": 1e18, "P": 1e15, "T": 1e12, "G": 1e9, "M": 1e6, "k": 1e3, "h": 1e2,
            "da": 1e1, "d": 1e-1, "c": 1e-2, "m": 1e-3, "u": 1e-6, "µ": 1e-6, "μ": 1e-6, "n": 1e-9, "p": 1e-12, "f": 1e-15,
            "a": 1e-18, "z": 1e-21, "y": 1e-24, "r": 1e-27, "q": 1e-30}

# CODATA 2022; the first seven are exact
CONSTANTS = {
    "c": (299792458, dims(m=1, s=-1), "speed of light"),
    "planck": (6.62607015e-34, dims(kg=1, m=2, s=-1), "Planck constant"),
    "hbar": (6.62607015e-34 / (2 * math.pi), dims(kg=1, m=2, s=-1), "reduced Planck constant"),
    "qe": (1.602176634e-19, dims(A=1, s=1), "elementary charge"),
    "kB": (1.380649e-23, dims(kg=1, m=2, s=-2, K=-1), "Boltzmann constant"),
    "NA": (6.02214076e23, dims(mol=-1), "Avogadro constant"),
    "R": (8.31446261815324, dims(kg=1, m=2, s=-2, K=-1, mol=-1), "gas constant"),
    "g0": (9.80665, dims(m=1, s=-2), "standard gravity"),
    "G": (6.67430e-11, dims(m=3, kg=-1, s=-2), "gravitational constant"),
    "eps0": (8.8541878188e-12, dims(kg=-1, m=-3, s=4, A=2), "vacuum permittivity"),
    "mu0": (1.25663706127e-6, dims(kg=1, m=1, s=-2, A=-2), "vacuum permeability"),
    "me": (9.1093837139e-31, dims(kg=1), "electron mass"),
    "mp": (1.67262192595e-27, dims(kg=1), "proton mass"),
    "mn": (1.67492750056e-27, dims(kg=1), "neutron mass"),
    "sigma": (5.670374419e-8, dims(kg=1, s=-3, K=-4), "Stefan-Boltzmann constant"),
    "pi": (math.pi, NONE, ""),
    "e": (math.e, NONE, ""),
}

KNOWN = {  # dimensions -> (a name for messages, a unit to show it in)
    dims(m=1): ("length", "m"), dims(kg=1): ("mass", "kg"), dims(s=1): ("time", "s"), dims(A=1): ("current", "A"),
    dims(K=1): ("temperature", "K"), dims(mol=1): ("amount of substance", "mol"), dims(m=2): ("area", None), dims(m=3): ("volume", None),
    dims(m=1, s=-1): ("speed", None), dims(m=1, s=-2): ("acceleration", None), dims(kg=1, m=1, s=-2): ("force", "N"),
    dims(kg=1, m=2, s=-2): ("energy", "J"), dims(kg=1, m=2, s=-3): ("power", "W"), dims(kg=1, m=-1, s=-2): ("pressure", "Pa"),
    dims(A=1, s=1): ("charge", "C"), dims(kg=1, m=2, s=-3, A=-1): ("voltage", "V"), dims(kg=1, m=2, s=-3, A=-2): ("resistance", "Ω"),
    dims(kg=-1, m=-2, s=4, A=2): ("capacitance", "F"), dims(kg=1, s=-2, A=-1): ("magnetic flux density", "T"),
    dims(kg=1, m=2, s=-2, A=-1): ("magnetic flux", "Wb"), dims(kg=1, m=2, s=-2, A=-2): ("inductance", "H"), dims(s=-1): ("frequency", "Hz"),
    dims(kg=1, m=1, s=-1): ("momentum", None), dims(kg=1, m=-3): ("density", None), dims(kg=1, m=2, s=-1): ("action", None),
    dims(kg=-1, m=-2, s=3, A=2): ("conductance", "S"), NONE: ("a pure number", None),
}

TEMPS = {"K": (1, 0), "degC": (1, 273.15), "°C": (1, 273.15), "degF": (5 / 9, 459.67 * 5 / 9), "°F": (5 / 9, 459.67 * 5 / 9)}


class Q:
    __slots__ = ("v", "d")

    def __init__(self, v, d=NONE):
        self.v, self.d = float(v), tuple(d)

    def __mul__(self, o):
        return Q(self.v * o.v, tuple(a + b for a, b in zip(self.d, o.d)))

    def __truediv__(self, o):
        if o.v == 0:
            raise ValueError("division by zero")
        return Q(self.v / o.v, tuple(a - b for a, b in zip(self.d, o.d)))

    def add(self, o, sign):
        if self.d != o.d:
            raise ValueError("cannot %s %s and %s" % ("add" if sign > 0 else "subtract", describe(self.d), describe(o.d)))
        return Q(self.v + sign * o.v, self.d)

    def power(self, n):
        d = tuple(a * n for a in self.d)
        if any(abs(x - round(x)) > 1e-9 for x in d):
            raise ValueError("%s to the power %g has no unit" % (describe(self.d), n))
        if self.v < 0 and n != int(n):
            raise ValueError("a negative number to a broken power")
        return Q(self.v ** n, tuple(int(round(x)) for x in d))


def base_text(d):
    parts = []
    for name, e in zip(BASE, d):
        if e:
            parts.append(name if e == 1 else "%s^%d" % (name, e))
    return " ".join(parts) or "1"


def describe(d):
    known = KNOWN.get(d)
    return "%s (%s)" % (known[0], base_text(d)) if known and d != NONE else base_text(d) if d != NONE else "a pure number"


def lookup(name):
    """A constant, a unit, or a prefix with a unit. -> Q."""
    if name in CONSTANTS:
        v, d, _ = CONSTANTS[name]
        return Q(v, d)
    if name in UNITS:
        f, d, _ = UNITS[name]
        return Q(f, d)
    for p in sorted(PREFIXES, key=len, reverse=True):
        if name.startswith(p) and name[len(p):] in UNITS and UNITS[name[len(p):]][2]:
            f, d, _ = UNITS[name[len(p):]]
            return Q(f * PREFIXES[p], d)
    if name in TEMPS and name != "K":
        raise ValueError("%s only works in a plain conversion such as \"25 degC in K\"; use K in a calculation" % name)
    raise ValueError("unknown unit or name: %s" % name)


TOKEN = re.compile(r"\s*(?:(\d+(?:[.,]\d*)?(?:[eE][+-]?\d+)?|[.,]\d+(?:[eE][+-]?\d+)?)|([A-Za-z_µμΩΩÅ°%][A-Za-z0-9_µμΩΩÅ]*)|(\*\*|[-+*/^()·×²³]))")
FUNCS = {"sqrt", "exp", "ln", "log", "sin", "cos", "tan", "abs"}


def tokens(text):
    out, i = [], 0
    text = text.strip()
    while i < len(text):
        m = TOKEN.match(text, i)
        if not m or m.end() == i:
            raise ValueError("cannot read %r" % text[i:i + 10])
        num, name, op = m.groups()
        if num:
            out.append(("num", float(num.replace(",", "."))))
        elif name:
            out.append(("name", name))
        else:
            op = {"**": "^", "·": "*", "×": "*"}.get(op, op)
            if op in "²³":
                out += [("op", "^"), ("num", 2.0 if op == "²" else 3.0)]
            else:
                out.append(("op", op))
        i = m.end()
    return out


class Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        v = self.sum()
        if self.i < len(self.t):
            raise ValueError("unexpected %r" % (self.peek()[1],))
        return v

    def sum(self):
        v = self.term()
        while self.peek() in (("op", "+"), ("op", "-")):
            sign = 1 if self.take()[1] == "+" else -1
            v = v.add(self.term(), sign)
        return v

    def term(self):
        v = self.product()
        while self.peek() in (("op", "*"), ("op", "/")):
            op = self.take()[1]
            r = self.product()
            v = v * r if op == "*" else v / r
        return v

    def starts(self):
        kind, val = self.peek()
        return kind in ("num", "name") or (kind, val) == ("op", "(")

    def product(self):
        """Things written side by side are multiplied first: J/kg K is J/(kg K)."""
        v = self.unary()
        while self.starts():
            v = v * self.unary()
        return v

    def unary(self):
        if self.peek() in (("op", "-"), ("op", "+")):
            neg = self.take()[1] == "-"
            v = self.unary()
            return Q(-v.v, v.d) if neg else v
        return self.power()

    def power(self):
        v = self.atom()
        if self.peek() == ("op", "^"):
            self.take()
            e = self.unary()
            if e.d != NONE:
                raise ValueError("a power must be a pure number, not %s" % describe(e.d))
            v = v.power(e.v)
        return v

    def atom(self):
        kind, val = self.take()
        if kind == "num":
            return Q(val)
        if (kind, val) == ("op", "("):
            v = self.sum()
            if self.take() != ("op", ")"):
                raise ValueError("a parenthesis is missing")
            return v
        if kind == "name":
            if val in FUNCS and self.peek() == ("op", "("):
                return function(val, self.atom())
            return lookup(val)
        raise ValueError("unexpected %s" % ("end" if kind is None else repr(val)))


def function(name, x):
    if name == "sqrt":
        return x.power(0.5)
    if name == "abs":
        return Q(abs(x.v), x.d)
    if x.d != NONE:
        raise ValueError("%s needs a pure number or an angle, not %s" % (name, describe(x.d)))
    if name in ("ln", "log") and x.v <= 0:
        raise ValueError("%s(%g) is not defined" % (name, x.v))
    return Q({"exp": math.exp, "ln": math.log, "log": math.log10, "sin": math.sin, "cos": math.cos, "tan": math.tan}[name](x.v))


def evaluate(text):
    return Parser(tokens(text)).parse()


SPLIT = re.compile(r"\s+(?:in|to|->)\s+|\s*->\s*")
TEMP_ONLY = re.compile(r"^\s*([+-]?\d+(?:[.,]\d*)?(?:[eE][+-]?\d+)?)\s*(K|degC|degF|°C|°F)\s*$")


def calculate(text):
    """-> dict with value, dims, unit text and, for a conversion, the target."""
    parts = SPLIT.split(text.strip())
    if len(parts) > 2:
        raise ValueError("only one conversion at a time")
    source = parts[0]
    target = parts[1].strip() if len(parts) == 2 else None
    m = TEMP_ONLY.match(source)
    if m and target in TEMPS:
        v, u = float(m.group(1).replace(",", ".")), m.group(2)
        kelvin = v * TEMPS[u][0] + TEMPS[u][1]
        if kelvin < 0:
            raise ValueError("below absolute zero")
        out = (kelvin - TEMPS[target][1]) / TEMPS[target][0]
        return {"value": out, "unit": target, "dimension": "temperature"}
    q = evaluate(source)
    if target:
        t = evaluate(target)
        if t.d != q.d:
            hint = ""
            if re.search(r"[A-Za-z]\s+\d", source):
                hint = " (things side by side are multiplied: write 3 h + 20 min, not 3 h 20 min)"
            raise ValueError("cannot convert %s to %s%s" % (describe(q.d), describe(t.d), hint))
        return {"value": q.v / t.v, "unit": target, "dimension": KNOWN.get(q.d, ("",))[0]}
    known = KNOWN.get(q.d)
    name = known[1] if known and known[1] else base_text(q.d) if q.d != NONE else ""
    return {"value": q.v, "unit": name, "dimension": known[0] if known else "", "si": base_text(q.d)}


def fmt(v, digits):
    if v == 0:
        return "0"
    a = abs(v)
    if 1e-4 <= a < 1e9:
        s = "%.*g" % (digits, v)
        return s
    return ("%.*e" % (digits - 1, v)).replace("e+", "e").replace("e0", "e").replace("e-0", "e-")


def main(argv=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="unitcalc", description="A calculator that knows units, dimensions and the constants of physics.",
                                 epilog='examples: unitcalc "72 km/h * 3 min in m"   unitcalc "planck c / 500 nm in eV"   unitcalc "25 degC in K"')
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("expression", nargs="*", help="what to calculate, with \"in UNIT\" to convert")
    ap.add_argument("--digits", type=int, default=6, help="significant digits (default 6)")
    ap.add_argument("--constants", action="store_true", help="list the constants")
    ap.add_argument("--units", action="store_true", help="list the units")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.constants:
        for k, (v, d, title) in CONSTANTS.items():
            if title:
                out.write("%-7s %-16s %-24s %s\n" % (k, fmt(v, 10), base_text(d), title))
        return 0
    if a.units:
        for k, (f, d, p) in UNITS.items():
            out.write("%-9s = %-14s %s%s\n" % (k, fmt(f, 10), base_text(d), "   (takes prefixes)" if p else ""))
        out.write("temperatures, in plain conversions only: K, degC, degF\n")
        return 0
    if not a.expression:
        ap.print_usage(sys.stderr)
        return 2
    try:
        r = calculate(" ".join(a.expression))
    except ValueError as exc:
        sys.stderr.write("unitcalc: error: %s\n" % exc)
        return 2
    if a.json:
        out.write(json.dumps(r, ensure_ascii=False) + "\n")
        return 0
    digits = min(15, max(1, a.digits))
    line = (fmt(r["value"], digits) + " " + r["unit"]).strip()
    if r.get("dimension") and r["dimension"] != "a pure number":
        line += "   (%s%s)" % (r["dimension"], ", " + r["si"] if r.get("si") and r["si"] != r["unit"] else "")
    out.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
