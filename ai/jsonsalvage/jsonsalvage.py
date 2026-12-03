#!/usr/bin/env python3
"""jsonsalvage - get valid JSON out of what a language model answered.

Models wrap JSON in code fences and sentences, leave trailing commas, write True and None, add comments, use single quotes,
forget quotes around keys, or stop in the middle when they run out of tokens. jsonsalvage finds the JSON, repairs these
mistakes, says which repairs it made, and can check that the fields you need are there and of the right type.
Standard library only. Nothing is sent anywhere.

Exit codes: 0 = valid JSON printed, 1 = no JSON found, still invalid, or a required field missing, 2 = usage error.
"""
import argparse
import json
import re
import sys

__version__ = "1.0.0"

FENCE = re.compile(r"```[ \t]*(?:json5?|javascript|js)?[ \t]*\n(.*?)```", re.S | re.I)
LITERALS = {"True": "true", "False": "false", "None": "null", "NaN": "null", "Infinity": "null", "undefined": "null"}
TYPES = {"string": str, "number": (int, float), "integer": int, "boolean": bool, "array": list, "object": dict, "null": type(None)}


def candidates(text):
    """Pieces of the text that may be the JSON: fenced blocks first, then each balanced { } or [ ], longest first."""
    out = [m.group(1) for m in FENCE.finditer(text)]
    starts = [i for i, c in enumerate(text) if c in "{["]
    found = []
    for s in starts:
        if any(a <= s < b for a, b in found):
            continue
        e = _end(text, s)
        found.append((s, e))
    found.sort(key=lambda r: r[0] - r[1])
    out += [text[a:b] for a, b in found]
    return out


def _end(text, s):
    """Where the value that starts at s ends, or the end of the text when it was cut off."""
    depth, in_str, quote, esc = 0, False, "", False
    for i in range(s, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                in_str = False
        elif c in "\"'":
            in_str, quote = True, c
        elif c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def repair(s):
    """-> (text, [repairs]). Works outside strings only, so that the content of strings is never changed."""
    fixes = set()
    out, i, n = [], 0, len(s)
    stack = []
    while i < n:
        c = s[i]
        if c in "\"'":
            j, buf, closed = i + 1, [], False
            while j < n:
                if s[j] == "\\" and j + 1 < n:
                    nxt = s[j + 1]
                    buf.append("'" if c == "'" and nxt == "'" else "\\" + nxt)     # \' means ' in a single-quoted string
                    j += 2
                    continue
                if s[j] == c:
                    closed = True
                    break
                if s[j] == "\n":
                    buf.append("\\n")
                    fixes.add("line break inside a string")
                    j += 1
                    continue
                buf.append('\\"' if c == "'" and s[j] == '"' else s[j])
                j += 1
            if c == "'":
                fixes.add("single quotes")
            if not closed:
                fixes.add("cut off in a string")
            out.append('"' + "".join(buf) + '"')
            i = j + 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] in "/*":
            end = s.find("\n", i) if s[i + 1] == "/" else s.find("*/", i + 2)
            i = n if end < 0 else end + (0 if s[i + 1] == "/" else 2)
            fixes.add("comments")
            continue
        if c == "#":
            end = s.find("\n", i)
            i = n if end < 0 else end
            fixes.add("comments")
            continue
        if c in "{[":
            stack.append("}" if c == "{" else "]")
        elif c in "}]":
            # a comma just before a closing bracket
            k = len(out) - 1
            while k >= 0 and out[k].isspace():
                k -= 1
            if k >= 0 and out[k] == ",":
                del out[k]
                fixes.add("trailing commas")
            if stack:
                stack.pop()
        elif c.isalpha() or c == "_":
            j = i
            while j < n and (s[j].isalnum() or s[j] in "_$"):
                j += 1
            word = s[i:j]
            rest = s[j:].lstrip()
            if rest.startswith(":") and stack and stack[-1] == "}":
                out.append('"%s"' % word)
                fixes.add("keys without quotes")
            elif word in LITERALS:
                out.append(LITERALS[word])
                fixes.add("Python or JavaScript literals")
            else:
                out.append(word)
            i = j
            continue
        out.append(c)
        i += 1
    if stack:
        text = "".join(out).rstrip()
        while text.endswith(","):
            text = text[:-1].rstrip()
        if text.endswith(":"):
            text += " null"
        text += "".join(reversed(stack))
        fixes.add("cut off: closed %d bracket(s)" % len(stack))
        return text, sorted(fixes)
    return "".join(out), sorted(fixes)


def salvage(text):
    """-> (value, [repairs]). Raises ValueError when nothing in the text can be made into JSON."""
    text = text.lstrip("﻿")
    for c in candidates(text):
        try:
            return json.loads(c), []
        except ValueError:
            pass
        fixed, fixes = repair(c)
        try:
            return json.loads(fixed), fixes
        except ValueError:
            continue
    raise ValueError("no JSON found that could be repaired")


def check(value, specs):
    """Specs such as 'name', 'items[].id:integer', 'meta.score:number'. -> [problems]."""
    problems = []
    for spec in specs:
        path, _, want = spec.partition(":")
        if want and want not in TYPES:
            raise ValueError("unknown type %r in %r (known: %s)" % (want, spec, ", ".join(TYPES)))
        for where, v in _walk(value, [p for p in path.split(".") if p], "$"):
            if v is _MISSING:
                problems.append("%s is missing" % where)
            elif isinstance(v, _NotArray):
                problems.append("%s is %s, not an array" % (where, _name(v.value)))
            elif want and not (isinstance(v, TYPES[want]) and not (want in ("number", "integer") and isinstance(v, bool))):
                problems.append("%s is %s, not %s" % (where, _name(v), want))
    return problems


_MISSING = object()


class _NotArray:
    def __init__(self, value):
        self.value = value


def _name(v):
    return {dict: "an object", list: "an array", str: "a string", bool: "a boolean", type(None): "null"}.get(type(v), "a number")


def _walk(v, parts, where):
    if not parts:
        yield where, v
        return
    head, rest = parts[0], parts[1:]
    each = head.endswith("[]")
    key = head[:-2] if each else head
    if key:
        if not isinstance(v, dict) or key not in v:
            yield where + "." + key, _MISSING
            return
        v, where = v[key], where + "." + key
    if each:
        if not isinstance(v, list):
            yield where, _NotArray(v)
            return
        for i, item in enumerate(v):
            yield from _walk(item, rest, "%s[%d]" % (where, i))
    else:
        yield from _walk(v, rest, where)


def main(argv=None, stdin=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="jsonsalvage", description="Get valid JSON out of what a language model answered.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("file", nargs="?", default="-", help="the answer of the model (default: stdin)")
    ap.add_argument("--require", action="append", default=[], metavar="PATH[:TYPE]",
                    help="a field that must be there, such as items[].id:integer (can be repeated, or comma-separated)")
    ap.add_argument("--compact", action="store_true", help="print on one line")
    ap.add_argument("--strict", action="store_true", help="exit 1 when anything had to be repaired")
    a = ap.parse_args(argv)
    try:
        if a.file == "-":
            text = (stdin or sys.stdin).read()
        else:
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        specs = [s.strip() for r in a.require for s in r.split(",") if s.strip()]
        try:
            value, fixes = salvage(text)
        except ValueError as exc:
            sys.stderr.write("jsonsalvage: %s\n" % exc)
            return 1
        problems = check(value, specs)
    except (OSError, ValueError) as exc:
        sys.stderr.write("jsonsalvage: error: %s\n" % exc)
        return 2
    out.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) if a.compact else json.dumps(value, ensure_ascii=False, indent=2))
    out.write("\n")
    if fixes:
        sys.stderr.write("jsonsalvage: repaired " + ", ".join(fixes) + "\n")
    for p in problems:
        sys.stderr.write("jsonsalvage: %s\n" % p)
    return 1 if problems or (a.strict and fixes) else 0


if __name__ == "__main__":
    sys.exit(main())
