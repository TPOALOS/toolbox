#!/usr/bin/env python3
"""tokcount - how many tokens is this prompt, file or folder? Offline estimate, with a context-window check.

LLM bills and context limits are counted in tokens, and every model family counts them a little differently.
tokcount cannot run a vendor tokenizer (that needs a download or a network call), so it gives an ESTIMATE with a
range, good enough to answer "will this fit?", "which files are eating my context?" and "roughly what will this cost?".
Model sizes and prices change, so none are built in: put the numbers from your provider's page in a small JSON file
(see `tokcount models --example`). Nothing is sent anywhere. Standard library only.
Exit codes: 0 = fine, 1 = over the --budget or over the model's context window, 2 = usage error.
"""
import argparse
import fnmatch
import json
import math
import os
import re
import sys
from decimal import Decimal, InvalidOperation

__version__ = "1.0.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build"}
MAX_FILE = 5 * 1024 * 1024
LOW_FACTOR, HIGH_FACTOR = 0.85, 1.25  # typical spread between tokenizer families
CONFIG_ENV = "TOKCOUNT_MODELS"
DEFAULT_CONFIG = os.path.join(os.path.expanduser("~"), ".config", "tokcount", "models.json")
EXAMPLE_MODELS = {
    "models": {
        "example-small": {"context_window": 128000, "input_per_mtok": 0.0, "output_per_mtok": 0.0, "scale": 1.0},
        "example-large": {"context_window": 200000, "input_per_mtok": 0.0, "output_per_mtok": 0.0, "scale": 1.0},
    }
}
PIECE = re.compile(r"[^\W\d_]+|\d+|\s+|[^\w\s]|_")
CJK = re.compile("[⺀-鿿가-힯豈-﫿぀-ヿ]")


def _word_tokens(word):
    """Tokens for one run of letters: short words are one token, long ones split into sub-words."""
    n = len(word)
    ascii_word = word.isascii()
    if n <= 6 and ascii_word:
        return 1.0
    if ascii_word:
        return 1.0 + (n - 1) // 5 * 0.95
    cjk = len(CJK.findall(word))
    other = n - cjk
    return cjk * 1.3 + (1.0 + other * 0.45 if other else 0)  # accented letters split more often than plain ASCII


def estimate(text, scale=1.0):
    """-> {"tokens": likely, "low": ..., "high": ..., "chars": n, "chars_per_token": ...}"""
    total = 0.0
    for piece in PIECE.findall(text):
        c = piece[0]
        if piece.isspace():
            newlines = piece.count("\n")
            spaces = len(piece) - newlines
            total += newlines * 0.9 + (0.5 if spaces > 1 else 0) + (spaces > 8) * 0.5  # a single space merges into the next word
        elif c.isdigit():
            total += math.ceil(len(piece) / 3.0)
        elif piece == "_" or not (c.isalpha() or c.isdigit()):
            total += 1.0 if ord(c) < 0x2000 else 2.0  # symbols and emoji cost more
        else:
            total += _word_tokens(piece)
    likely = int(round(total * scale))
    low, high = int(math.floor(likely * LOW_FACTOR)), int(math.ceil(likely * HIGH_FACTOR))
    chars = len(text)
    return {"tokens": likely, "low": low, "high": high, "chars": chars,
            "chars_per_token": round(chars / likely, 2) if likely else 0.0}


def load_models(path=None):
    """Model profiles from JSON. Returns {name: profile}. Raises ValueError on malformed content."""
    path = path or os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    models = data.get("models") if isinstance(data, dict) else None
    if not isinstance(models, dict):
        raise ValueError('%s must look like {"models": {"name": {"context_window": 200000, ...}}}' % path)
    out = {}
    for name, prof in models.items():
        if not isinstance(prof, dict):
            raise ValueError("model %r must be an object" % name)
        clean = {"name": name, "context_window": None, "input_per_mtok": None, "output_per_mtok": None, "scale": 1.0}
        for key in ("context_window", "input_per_mtok", "output_per_mtok", "scale"):
            if prof.get(key) is None:
                continue
            value = prof[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0 or not math.isfinite(value):
                raise ValueError("model %r: %s must be a non-negative number" % (name, key))
            if key == "scale" and not 0.2 <= value <= 5:
                raise ValueError("model %r: scale must be between 0.2 and 5" % name)
            if key == "context_window" and value == 0:
                raise ValueError("model %r: context_window must be positive" % name)
            clean[key] = value
        out[name] = clean
    return out


def cost(tokens, per_mtok):
    """Dollar-style cost for ``tokens`` at ``per_mtok`` per million tokens (exact Decimal), or None when unpriced."""
    if per_mtok is None:
        return None
    try:
        return Decimal(tokens) * Decimal(str(per_mtok)) / Decimal(1_000_000)
    except InvalidOperation:
        return None


def is_binary(data):
    return b"\x00" in data[:8192]


def read_text(path):
    """File text, or None for binary/oversized/unreadable files."""
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if is_binary(data):
        return None
    return data.decode("utf-8", errors="replace")


def collect(paths, exclude=()):
    """Yield file paths from files and folders (symlinks are not followed)."""
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not any(fnmatch.fnmatch(d, e) for e in exclude))
                for n in sorted(names):
                    full = os.path.join(root, n)
                    if os.path.islink(full) or any(fnmatch.fnmatch(n, e) or fnmatch.fnmatch(full, e) for e in exclude):
                        continue
                    yield full
        else:
            yield p


def analyse(paths, scale=1.0, exclude=()):
    files, skipped = [], []
    for f in collect(paths, exclude):
        text = read_text(f)
        if text is None:
            skipped.append(f)
            continue
        est = estimate(text, scale)
        est["path"] = f
        files.append(est)
    return files, skipped


def totals(files):
    t = {"tokens": 0, "low": 0, "high": 0, "chars": 0, "files": len(files)}
    for f in files:
        for k in ("tokens", "low", "high", "chars"):
            t[k] += f[k]
    return t


def human(n):
    return "{:,}".format(int(n))


def money(value):
    if value is None:
        return "n/a (set a price in the models file)"
    return "%.4f" % value if value < 1 else "%.2f" % value


def main(argv=None, stdin=None):
    ap = argparse.ArgumentParser(description="Estimate tokens, context fit and cost offline.")
    sub_models = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("paths", nargs="*", help="files or folders; '-' or nothing reads stdin")
    ap.add_argument("--model", help="a profile from your models file (context window, prices, scale)")
    ap.add_argument("--models-file", help="JSON file with model profiles (default: $TOKCOUNT_MODELS or ~/.config/tokcount/models.json)")
    ap.add_argument("--budget", type=int, help="exit 1 when the likely token count is above this")
    ap.add_argument("--output-tokens", type=int, default=0, help="tokens you expect back, to include output cost")
    ap.add_argument("--top", type=int, default=0, help="list the N biggest files")
    ap.add_argument("--by-ext", action="store_true", help="group totals by file extension")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip names or paths matching this glob (repeatable)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--example", action="store_true", help="print an example models file and exit")
    args = ap.parse_args(argv)
    stdin = stdin or sys.stdin
    if args.example:
        print(json.dumps(EXAMPLE_MODELS, indent=2))
        return 0
    try:
        models = load_models(args.models_file)
        profile = None
        if args.model:
            if args.model not in models:
                known = ", ".join(sorted(models)) or "none configured"
                raise ValueError("unknown model %r (configured: %s). Create a models file; see --example" % (args.model, known))
            profile = models[args.model]
        scale = profile["scale"] if profile else 1.0
        if args.paths in ([], ["-"]):
            text = stdin.read()
            est = estimate(text, scale)
            est["path"] = "<stdin>"
            files, skipped = [est], []
        else:
            for p in args.paths:
                if not os.path.exists(p):
                    raise ValueError("no such file or folder: %s" % p)
            files, skipped = analyse(args.paths, scale, args.exclude)
    except ValueError as exc:
        print("tokcount: %s" % exc, file=sys.stderr)
        return 2
    if args.budget is not None and args.budget < 0:
        print("tokcount: --budget must be positive", file=sys.stderr)
        return 2
    tot = totals(files)
    window = profile["context_window"] if profile else None
    over_window = bool(window and tot["tokens"] > window)
    over_budget = args.budget is not None and tot["tokens"] > args.budget
    in_cost = cost(tot["tokens"], profile["input_per_mtok"]) if profile else None
    out_cost = cost(args.output_tokens, profile["output_per_mtok"]) if profile and args.output_tokens else None
    total_cost = None if in_cost is None else in_cost + (out_cost or Decimal(0))
    by_ext = {}
    for f in files:
        ext = os.path.splitext(f["path"])[1].lower() or "(none)"
        e = by_ext.setdefault(ext, {"tokens": 0, "files": 0})
        e["tokens"] += f["tokens"]
        e["files"] += 1
    ranked = sorted(files, key=lambda f: -f["tokens"])
    if args.json:
        out = {"estimate": {"tokens": tot["tokens"], "low": tot["low"], "high": tot["high"], "chars": tot["chars"],
                            "files": tot["files"]}, "skipped": len(skipped), "model": args.model,
               "context_window": window, "context_used_percent": round(100 * tot["tokens"] / window, 1) if window else None,
               "fits": None if not window else not over_window, "budget": args.budget, "over_budget": over_budget,
               "input_cost": None if in_cost is None else str(in_cost), "total_cost": None if total_cost is None else str(total_cost),
               "note": "an estimate; tokenizers differ by model",
               "top": [{"path": f["path"], "tokens": f["tokens"]} for f in ranked[:args.top]] if args.top else [],
               "by_extension": by_ext if args.by_ext else {}}
        print(json.dumps(out, indent=2))
    else:
        print("about %s tokens (likely range %s to %s) in %s file(s), %s characters" % (
            human(tot["tokens"]), human(tot["low"]), human(tot["high"]), human(tot["files"]), human(tot["chars"])))
        if window:
            print("context window %s: %.1f%% used, %s" % (args.model, 100.0 * tot["tokens"] / window,
                                                         "OVER the window" if over_window else "fits (%s tokens left)" % human(window - tot["tokens"])))
        if profile and (profile["input_per_mtok"] is not None):
            print("input cost about %s%s" % (money(in_cost), "; with %s output tokens about %s" % (
                human(args.output_tokens), money(total_cost)) if out_cost is not None else ""))
        elif profile:
            print("no prices configured for %s: add input_per_mtok / output_per_mtok to see costs" % args.model)
        if args.budget is not None:
            print("budget %s: %s" % (human(args.budget), "OVER by %s" % human(tot["tokens"] - args.budget) if over_budget else "ok"))
        if args.top:
            print("\nBiggest files:")
            for f in ranked[:args.top]:
                print("  %10s  %s" % (human(f["tokens"]), f["path"]))
        if args.by_ext:
            print("\nBy extension:")
            for ext, e in sorted(by_ext.items(), key=lambda kv: -kv[1]["tokens"]):
                print("  %10s  %-8s %d file(s)" % (human(e["tokens"]), ext, e["files"]))
        if skipped:
            print("\n(%d binary, oversized or unreadable file(s) skipped)" % len(skipped), file=sys.stderr)
        print("this is an offline estimate; exact counts depend on the model's own tokenizer", file=sys.stderr)
    return 1 if (over_window or over_budget) else 0


if __name__ == "__main__":
    sys.exit(main())
