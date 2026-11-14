#!/usr/bin/env python3
"""symlinkcheck: scan a directory tree for risky symlinks. Never follows links while walking.

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage/input error.
"""
import argparse
import errno
import json
import os
import re
import stat
import sys

VERSION = "1.0.0"
SEVERITIES = ["low", "medium", "high"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_TARGET = 4096

RISK_FIX = {
    "dangling": ("The link points at nothing. A program that trusts it may fail, or an attacker may later create the target and have it picked up.",
                 "Delete the link or restore its target."),
    "escape": ("The link leads outside the scanned tree, so copying, archiving, serving or deleting this tree can read or touch files elsewhere.",
               "Replace it with a link or copy inside the tree, or exclude it when packaging."),
    "loop": ("The link points back at itself or one of its own parent directories; tools that follow links recurse until they fail.",
             "Delete the link."),
    "sensitive": ("The link points at a credential or system secret. Anything that follows it from this tree can read or overwrite that file.",
                  "Remove the link; never place references to secrets inside shared or served trees."),
}

# Absolute sensitive locations (prefix match on path components).
SENSITIVE_ABS = [
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/master.passwd", "/etc/ssh",
    "/etc/passwd", "/root", "/var/run/docker.sock", "/run/docker.sock", "/dev/mem", "/dev/kmem",
    "/proc/kcore", "/etc/ssl/private",
]
SENSITIVE_HOME_REL = [".ssh", ".aws", ".gnupg", ".kube", ".netrc", ".docker/config.json", ".config/gcloud",
                      ".git-credentials", ".npmrc", ".pypirc", ".azure"]
_HOME_RE = re.compile(r"^/(?:home|Users)/[^/]+/(" + "|".join(re.escape(x) for x in SENSITIVE_HOME_REL) + r")(?:/|$)")
_PROC_ENV_RE = re.compile(r"^/proc/(?:\d+|self)/(?:environ|mem)$")


def clean(s):
    out = []
    for ch in str(s):
        if ch == "\\":
            out.append("\\\\")
        elif ch.isprintable():
            out.append(ch)
        else:
            o = ord(ch)
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o if o < 0x10000 else "\\U%08x" % o)
    return "".join(out)


def _under(path, base):
    return path == base or path.startswith(base.rstrip("/") + "/")


def sensitive_match(path, home=None):
    """Return a short description if the absolute normalised path is sensitive, else None."""
    if not path.startswith("/"):
        return None
    cands = [path]
    for pre in ("/private",):  # macOS: /etc is /private/etc
        if path.startswith(pre + "/"):
            cands.append(path[len(pre):])
    for p in cands:
        for s in SENSITIVE_ABS:
            if _under(p, s):
                return s
        if _PROC_ENV_RE.match(p):
            return "/proc/*/environ"
        m = _HOME_RE.match(p)
        if m:
            return "~/" + m.group(1)
    if home:
        h = home.rstrip("/")
        for rel in SENSITIVE_HOME_REL:
            if _under(path, h + "/" + rel):
                return "~/" + rel
    return None


def _lexical_target(link_path, target):
    """Absolute normalised target without touching the filesystem beyond the link's own location."""
    if os.path.isabs(target):
        return os.path.normpath(target)
    return os.path.normpath(os.path.join(os.path.dirname(link_path), target))


def make_finding(kind, severity, rel, target, resolved, detail):
    risk, fix = RISK_FIX[kind]
    return {"id": kind, "severity": severity, "path": clean(rel), "target": clean(target),
            "resolved": clean(resolved) if resolved else None, "detail": clean(detail), "risk": risk, "fix": fix}


def classify(link_path, rel, root_real, home=None):
    """Return list of findings for one symlink. Only stat/readlink/realpath, no content reads."""
    out = []
    try:
        target = os.readlink(link_path)
    except OSError as e:
        return [make_finding("dangling", "low", rel, "?", None, "cannot read link: %s" % e.strerror)]
    if len(target) > MAX_TARGET:
        target = target[:MAX_TARGET]
    parent_real = os.path.realpath(os.path.dirname(link_path))
    lex = _lexical_target(os.path.join(parent_real, os.path.basename(link_path)), target)
    state = "ok"
    try:
        os.stat(link_path)
    except OSError as e:
        state = "loop" if e.errno == errno.ELOOP else "dangling"
    resolved = None
    if state == "ok":
        resolved = os.path.realpath(link_path)
        eff = resolved
    else:
        eff = lex
    if state == "loop":
        out.append(make_finding("loop", "medium", rel, target, None, "symlink cycle"))
    elif state == "dangling":
        out.append(make_finding("dangling", "low", rel, target, None, "target does not exist"))
    elif os.path.isdir(link_path) and (parent_real == resolved or _under(parent_real, resolved)):
        out.append(make_finding("loop", "medium", rel, target, resolved, "points at itself or a parent directory"))
    if not _under(eff, root_real) and state != "loop":
        out.append(make_finding("escape", "medium", rel, target, resolved or lex, "target is outside the scan root"))
    s = sensitive_match(eff, home)
    if s is None and eff != lex:
        s = sensitive_match(lex, home)
    if s:
        out.append(make_finding("sensitive", "high", rel, target, resolved or lex, "points at sensitive location %s" % s))
    return out


def scan(root, max_entries=200000, max_depth=64, home=None):
    root_real = os.path.realpath(root)
    result = {"root": clean(root), "root_resolved": clean(root_real), "scanned": 0, "symlinks": 0,
              "errors": 0, "truncated": False, "findings": []}
    stack = [(root_real, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            result["errors"] += 1
            continue
        with it:
            try:
                entries = list(it)
            except OSError:
                result["errors"] += 1
                continue
        for e in sorted(entries, key=lambda x: x.name, reverse=True):
            result["scanned"] += 1
            if result["scanned"] > max_entries:
                result["truncated"] = True
                return result
            try:
                is_link = e.is_symlink()
            except OSError:
                result["errors"] += 1
                continue
            rel = os.path.relpath(e.path, root_real)
            if is_link:
                result["symlinks"] += 1
                result["findings"].extend(classify(e.path, rel, root_real, home))
                continue
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                result["errors"] += 1
                continue
            if is_dir:
                if depth + 1 > max_depth:
                    result["truncated"] = True
                else:
                    stack.append((e.path, depth + 1))
    result["findings"].sort(key=lambda f: (-RANK[f["severity"]], f["path"], f["id"]))
    return result


def render_text(res, findings):
    lines = ["symlinkcheck: %s (%d entries, %d symlinks, %d findings)" % (
        res["root"], res["scanned"], res["symlinks"], len(findings))]
    for f in findings:
        lines.append("%-6s %-9s %s -> %s" % (f["severity"].upper(), f["id"], f["path"], f["target"]))
        lines.append("       %s" % f["detail"])
        lines.append("       risk: %s" % f["risk"])
        lines.append("       fix:  %s" % f["fix"])
    if res["truncated"]:
        lines.append("note: scan truncated by --max-entries/--max-depth")
    if res["errors"]:
        lines.append("note: %d directories could not be read" % res["errors"])
    if not findings:
        lines.append("clean")
    return "\n".join(lines)


def build_parser():
    p = argparse.ArgumentParser(prog="symlinkcheck", description="Scan a directory tree for dangling, escaping, looping and sensitive symlinks (never follows links).",
                                epilog="Exit codes: 0 clean, 1 findings at/above --fail-on, 2 usage or input error.")
    p.add_argument("directory", help="directory tree to scan")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low", help="lowest severity that causes exit 1 (default: low)")
    p.add_argument("--max-entries", type=int, default=200000, help="stop after this many entries (default 200000)")
    p.add_argument("--max-depth", type=int, default=64, help="do not descend deeper than this (default 64)")
    p.add_argument("--home", help="home directory whose .ssh/.aws/... count as sensitive (default: current user's)")
    p.add_argument("--version", action="version", version="symlinkcheck " + VERSION)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.max_entries < 1 or args.max_depth < 0:
        print("symlinkcheck: --max-entries must be >= 1 and --max-depth >= 0", file=sys.stderr)
        return 2
    if not os.path.isdir(args.directory):
        print("symlinkcheck: not a directory: %s" % clean(args.directory), file=sys.stderr)
        return 2
    home = args.home if args.home else os.path.expanduser("~")
    res = scan(args.directory, args.max_entries, args.max_depth, home)
    res["findings"].sort(key=lambda f: (-RANK[f["severity"]], f["path"], f["id"]))
    if args.json:
        out = dict(res)
        out.update({"tool": "symlinkcheck", "version": VERSION})
        print(json.dumps(out, indent=2))
    else:
        print(render_text(res, res["findings"]))
    th = RANK[args.fail_on]
    return 1 if any(RANK[f["severity"]] >= th for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
