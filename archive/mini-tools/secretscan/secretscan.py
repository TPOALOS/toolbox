#!/usr/bin/env python3
"""secretscan - find accidentally committed secrets in a folder.

Stdlib only. Prints file:line and a MASKED preview, never the full secret.
Exit code 1 if anything was found, 0 otherwise (handy for pre-commit/CI).
"""
import argparse
import fnmatch
import json
import os
import re
import sys

PATTERNS = {
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "telegram-bot-token": re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    "generic-secret": re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*["']([^"'\s]{12,})["']"""
    ),
}

PLACEHOLDER_HINTS = ("example", "your", "xxxx", "changeme", "placeholder", "<", "${", "{{")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".vscode"}
MAX_SIZE = 1_000_000


def mask(value):
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "..." + value[-2:]


def is_placeholder(value):
    low = value.lower()
    return any(h in low for h in PLACEHOLDER_HINTS)


def scan_text(text):
    """Return list of (line_number, type, masked_value) for the given text."""
    found = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS.items():
            for m in pattern.finditer(line):
                value = m.group(1) if m.lastindex else m.group(0)
                if is_placeholder(value):
                    continue
                shown = "(private key header)" if name == "private-key" else mask(value)
                found.append((lineno, name, shown))
    return found


def scan_file(path):
    try:
        if os.path.getsize(path) > MAX_SIZE:
            return []
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return []
    if b"\0" in raw[:1024]:
        return []
    text = raw.decode("utf-8", errors="ignore")
    return [
        {"file": path, "line": ln, "type": t, "preview": p}
        for ln, t, p in scan_text(text)
    ]


def scan_dir(root, ignore=()):
    results = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in ignore):
                continue
            results.extend(scan_file(path))
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find accidentally committed secrets.")
    ap.add_argument("path", nargs="?", default=".", help="folder to scan (default: .)")
    ap.add_argument("--ignore", action="append", default=[], help="glob to skip (repeatable)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    results = scan_dir(args.path, args.ignore)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"{r['file']}:{r['line']}: {r['type']}: {r['preview']}")
        print(f"\n{len(results)} possible secret(s) found.", file=sys.stderr)
    return 1 if results else 0


if __name__ == "__main__":
    sys.exit(main())
