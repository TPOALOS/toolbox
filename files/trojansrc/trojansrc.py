#!/usr/bin/env python3
"""trojansrc: scan source code for "Trojan Source" style attacks and look-alike characters.

Finds bidirectional control characters, invisible characters, NUL and control
bytes, byte-order marks in the middle of a file, and identifiers that mix
scripts or contain Cyrillic/Greek letters that look like Latin ones. It only
reads files (never writes, never executes, never follows symlinks).

Exit codes: 0 no findings, 1 findings, 2 usage or input error.
"""

import argparse
import json
import os
import re
import sys
import unicodedata

__version__ = "1.0.0"

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FILES = 100000
SKIP_DIRS = {".git", ".hg", ".svn"}
SEV_RANK = {"low": 0, "medium": 1, "high": 2}

BIDI_OVERRIDES = {  # embeddings, overrides, isolates (the Trojan Source set)
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
}
BIDI_OPENERS = {0x202A, 0x202B, 0x202D, 0x202E}   # closed by U+202C
ISOLATE_OPENERS = {0x2066, 0x2067, 0x2068}        # closed by U+2069
BIDI_MARKS = {0x200E, 0x200F, 0x061C}             # directional marks: weaker
INVISIBLE = {
    0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E,
    0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x3164, 0xFFA0, 0xFEFF,
}
LINE_BREAKS = {0x0085, 0x2028, 0x2029}
CONTROL_NAMES = {
    0x00: "NULL", 0x01: "START OF HEADING", 0x07: "BELL", 0x08: "BACKSPACE",
    0x0B: "LINE TABULATION", 0x0C: "FORM FEED", 0x0D: "CARRIAGE RETURN",
    0x1B: "ESCAPE", 0x7F: "DELETE", 0x85: "NEXT LINE", 0x9B: "CONTROL SEQUENCE INTRODUCER",
}

# Cyrillic and Greek letters that are (near) identical to a Latin letter.
CONFUSABLES = {
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y",
    0x0445: "x", 0x0455: "s", 0x0456: "i", 0x0458: "j", 0x04BB: "h", 0x0501: "d",
    0x051B: "q", 0x051D: "w", 0x04CF: "l",
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M", 0x041D: "H",
    0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T", 0x0425: "X", 0x0423: "Y",
    0x0406: "I", 0x0408: "J", 0x0405: "S",
    0x03BF: "o", 0x03BD: "v", 0x03B1: "a", 0x03B9: "i", 0x03BA: "k", 0x03C1: "p",
    0x03C4: "t", 0x03C5: "u", 0x03C7: "x",
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H", 0x0399: "I",
    0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T",
    0x03A5: "Y", 0x03A7: "X",
}
SCRIPT_GROUPS = {"HIRAGANA": "CJK", "KATAKANA": "CJK", "CJK": "CJK", "HANGUL": "CJK", "BOPOMOFO": "CJK"}
WORD_RE = re.compile(r"\w+", re.UNICODE)


def uplus(cp):
    return "U+%04X" % cp


def char_name(ch):
    cp = ord(ch)
    if cp in CONTROL_NAMES:
        return CONTROL_NAMES[cp]
    name = unicodedata.name(ch, "")
    if name:
        return name
    cat = unicodedata.category(ch)
    if 0xE0000 <= cp <= 0xE007F:
        return "TAG CHARACTER"
    if cat == "Cc":
        return "CONTROL CHARACTER"
    return "UNNAMED (category %s)" % cat


def escape_char(ch):
    cp = ord(ch)
    if cp < 0x100:
        return "\\x%02x" % cp
    if cp < 0x10000:
        return "\\u%04x" % cp
    return "\\U%08x" % cp


def safe_text(text, limit=300):
    """Printable rendering of arbitrary text: escapes anything non-printable or non-ASCII."""
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= ord(ch) < 0x7F or ch == "\t":
            out.append(ch)
        else:
            out.append(escape_char(ch))
    s = "".join(out)
    return s if len(s) <= limit else s[:limit] + "..."


def script_of(ch):
    if not unicodedata.category(ch).startswith("L"):
        return None
    name = unicodedata.name(ch, "")
    if not name:
        return None
    word = name.split(" ", 1)[0]
    if word == "CJK":
        return "CJK"
    return SCRIPT_GROUPS.get(word, word)


# --------------------------------------------------------------------------
# rough context tracking (code / string / comment); heuristic, not a parser
# --------------------------------------------------------------------------

class ContextTracker:
    def __init__(self):
        self.in_block = False

    def classify_line(self, line):
        """Return a list with one of 'code', 'string', 'comment' per character."""
        ctx = []
        i = 0
        n = len(line)
        quote = None
        while i < n:
            ch = line[i]
            two = line[i:i + 2]
            if self.in_block:
                ctx.append("comment")
                if two == "*/":
                    ctx.append("comment")
                    self.in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if quote:
                ctx.append("string")
                if ch == "\\" and i + 1 < n:
                    ctx.append("string")
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                i += 1
                continue
            if two == "/*":
                self.in_block = True
                ctx.extend(["comment", "comment"])
                i += 2
                continue
            if two == "//" or ch == "#" or two == "--":
                ctx.extend(["comment"] * (n - i))
                break
            if ch in "\"'`":
                quote = ch
                ctx.append("string")
                i += 1
                continue
            ctx.append("code")
            i += 1
        return ctx


# --------------------------------------------------------------------------
# scanning
# --------------------------------------------------------------------------

def make_finding(path, line, col, code, severity, ch, context, message, cols=None):
    f = {
        "path": path,
        "line": line,
        "col": col,
        "code": code,
        "severity": severity,
        "codepoint": uplus(ord(ch)) if ch else None,
        "name": char_name(ch) if ch else None,
        "context": context,
        "message": message,
    }
    f["_cols"] = sorted(cols) if cols else [col]
    return f


def scan_text(text, path="<text>"):
    """Scan decoded text and return a list of finding dicts."""
    findings = []
    tracker = ContextTracker()
    lines = text.split("\n")
    for lineno, raw in enumerate(lines, 1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if not any(ord(c) > 0x7E or (ord(c) < 0x20 and c not in "\t\r") or ord(c) == 0x7F for c in line):
            tracker.classify_line(line)  # keep block-comment state in sync
            continue
        ctx = tracker.classify_line(line)
        open_stack = []   # (cp, col) of unclosed bidi controls
        bidi_cols = []
        for idx, ch in enumerate(line):
            cp = ord(ch)
            col = idx + 1
            where = ctx[idx] if idx < len(ctx) else "code"
            if cp in BIDI_OVERRIDES:
                bidi_cols.append(col)
                label = BIDI_OVERRIDES[cp]
                sev = "high"
                findings.append(make_finding(
                    path, lineno, col, "bidi-control", sev, ch, where,
                    "bidirectional control (%s) in %s can make code display in a different order than it executes"
                    % (label, where)))
                if cp in BIDI_OPENERS or cp in ISOLATE_OPENERS:
                    open_stack.append((cp, col))
                elif cp == 0x202C:
                    for j in range(len(open_stack) - 1, -1, -1):
                        if open_stack[j][0] in BIDI_OPENERS:
                            del open_stack[j]
                            break
                elif cp == 0x2069:
                    for j in range(len(open_stack) - 1, -1, -1):
                        if open_stack[j][0] in ISOLATE_OPENERS:
                            del open_stack[j]
                            break
            elif cp in BIDI_MARKS:
                findings.append(make_finding(
                    path, lineno, col, "bidi-mark", "medium", ch, where,
                    "invisible directional mark in %s" % where))
            elif cp == 0xFEFF:
                if lineno == 1 and col == 1:
                    continue
                findings.append(make_finding(
                    path, lineno, col, "bom-midfile", "high", ch, where,
                    "byte-order mark / zero width no-break space in the middle of a file"))
            elif cp == 0:
                findings.append(make_finding(
                    path, lineno, col, "nul-byte", "high", ch, where,
                    "NUL byte in a text file can hide or truncate content in tools"))
            elif cp in INVISIBLE or 0xE0000 <= cp <= 0xE007F or (
                    unicodedata.category(ch) == "Cf" and cp not in BIDI_OVERRIDES):
                neighbours = line[max(0, idx - 1):idx] + line[idx + 1:idx + 2]
                ident = bool(re.search(r"\w", neighbours))
                if cp in (0x200C, 0x200D) and neighbours and all(ord(c) > 0x7F for c in neighbours) \
                        and where != "code":
                    sev = "low"
                else:
                    sev = "high" if (where == "code" or ident) else "medium"
                if 0xE0000 <= cp <= 0xE007F:
                    sev = "high"
                findings.append(make_finding(
                    path, lineno, col, "invisible-char", sev, ch, where,
                    "invisible character in %s%s" % (where, " next to identifier characters" if ident else "")))
            elif cp in LINE_BREAKS:
                findings.append(make_finding(
                    path, lineno, col, "unicode-linebreak", "medium", ch, where,
                    "Unicode line separator some editors show as a newline while compilers may not"))
            elif cp < 0x20 and ch not in "\t\r" or cp == 0x7F or 0x80 <= cp < 0xA0:
                findings.append(make_finding(
                    path, lineno, col, "control-char", "medium", ch, where,
                    "control character can hide text or fake terminal output"))
        for cp, col in open_stack:
            findings.append(make_finding(
                path, lineno, col, "bidi-unterminated", "high", chr(cp),
                ctx[col - 1] if col - 1 < len(ctx) else "code",
                "bidi control opened here is not closed on the same line; it can affect text after it"))
        if bidi_cols:
            first = bidi_cols[0]
            where = ctx[first - 1] if first - 1 < len(ctx) else "code"
            if where in ("string", "comment"):
                findings.append(make_finding(
                    path, lineno, first, "visual-order", "high", line[first - 1], where,
                    "line contains bidi controls inside a %s; displayed order can differ from logical order "
                    "(heuristic context)" % where, cols=bidi_cols))
        # identifiers: mixed scripts and look-alikes
        for m in WORD_RE.finditer(line):
            tok = m.group(0)
            if tok.isascii():
                continue
            scripts = set()
            first_bad = None
            for k, ch in enumerate(tok):
                if ch.isdigit() or ch == "_":
                    continue
                sc = script_of(ch)
                if sc is None:
                    continue
                scripts.add(sc)
            if not scripts:
                continue
            start = m.start()
            where = ctx[start] if start < len(ctx) else "code"
            conf = [(k, ch) for k, ch in enumerate(tok) if ord(ch) in CONFUSABLES]
            non_ascii_cols = [start + k + 1 for k, ch in enumerate(tok) if not ch.isascii()]
            if len(scripts) > 1:
                bad = conf[0] if conf else next((k, ch) for k, ch in enumerate(tok) if not ch.isascii())
                first_bad = (bad[0], bad[1])
                ch = first_bad[1]
                if conf:
                    shown = ", ".join("%s looks like '%s'" % (uplus(ord(c)), CONFUSABLES[ord(c)]) for _, c in conf[:3])
                    code = "homoglyph"
                    msg = "identifier mixes Latin with look-alike letters (%s)" % shown
                else:
                    code = "mixed-script"
                    msg = "identifier mixes scripts: %s" % ", ".join(sorted(scripts))
                sev = "high" if where == "code" else "medium"
                findings.append(make_finding(
                    path, lineno, start + first_bad[0] + 1, code, sev, ch, where, msg, cols=non_ascii_cols))
            elif where == "code" and conf and len(conf) == len(tok.replace("_", "")) \
                    and scripts <= {"CYRILLIC", "GREEK"}:
                ch = conf[0][1]
                findings.append(make_finding(
                    path, lineno, start + conf[0][0] + 1, "lookalike-identifier", "medium", ch, where,
                    "identifier made only of Cyrillic/Greek letters that look Latin ('%s' lookalike); "
                    "may shadow or imitate a Latin name" % CONFUSABLES[ord(ch)], cols=non_ascii_cols))
    findings.sort(key=lambda f: (f["line"], f["col"]))
    return findings


def preview_line(text_lines, lineno, cols=None):
    """Render a line with every non-ASCII or control character shown as a visible escape."""
    line = text_lines[lineno - 1]
    line = line[:-1] if line.endswith("\r") else line
    out = []
    for ch in line:
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= ord(ch) < 0x7F or ch == "\t":
            out.append(ch)
        else:
            out.append(escape_char(ch))
    s = "".join(out)
    return s if len(s) <= 400 else s[:400] + "..."


# --------------------------------------------------------------------------
# files
# --------------------------------------------------------------------------

def decode_source(data):
    """Return (text, None) or (None, reason) when the file is not scannable text."""
    sample = data[:8192]
    if sample and sample.count(b"\x00") / float(len(sample)) > 0.10:
        return None, "binary (many NUL bytes)"
    for enc in ("utf-8",):
        try:
            return data.decode(enc), None
        except UnicodeDecodeError:
            pass
    return None, "not valid UTF-8 (binary or other encoding)"


def parse_exts(values):
    exts = set()
    for v in values or []:
        for part in v.split(","):
            part = part.strip().lower()
            if part:
                exts.add(part if part.startswith(".") else "." + part)
    return exts


def scan_file(path, max_bytes, display=None):
    """Return (findings, skip_reason, text)."""
    display = display or path
    try:
        if os.path.islink(path):
            return [], "symlink (not followed)", None
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        return [], "unreadable: %s" % safe_text(exc.strerror or str(exc), 80), None
    if len(data) > max_bytes:
        return [], "larger than %d bytes" % max_bytes, None
    text, reason = decode_source(data)
    if text is None:
        return [], reason, None
    return scan_text(text, display), None, text


def iter_files(paths, ignore_exts, skipped, max_files):
    count = 0
    for top in paths:
        if os.path.isdir(top) and not os.path.islink(top):
            for root, dirs, files in os.walk(top, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d)))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    if os.path.splitext(name)[1].lower() in ignore_exts:
                        continue
                    count += 1
                    if count > max_files:
                        skipped.append({"path": safe_text(full), "reason": "file limit reached"})
                        return
                    yield full
        else:
            if os.path.splitext(top)[1].lower() in ignore_exts:
                continue
            yield top


def build_parser():
    p = argparse.ArgumentParser(
        prog="trojansrc",
        description="Scan source files for Trojan Source attacks: bidi controls, invisible characters, "
                    "homoglyph and mixed-script identifiers, NUL bytes and mid-file BOMs.",
        epilog="Exit codes: 0 clean, 1 findings, 2 usage/input error.",
    )
    p.add_argument("paths", nargs="+", help="files or directories to scan ('-' for stdin)")
    p.add_argument("--ignore-ext", action="append", default=[], metavar="EXT",
                   help="skip files with this extension (repeatable or comma separated, e.g. md,txt)")
    p.add_argument("--min-severity", choices=["low", "medium", "high"], default="low",
                   help="only report findings at or above this severity (default: low)")
    p.add_argument("--fix-preview", action="store_true",
                   help="show each flagged line with hidden/suspicious characters as visible escapes (read-only)")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                   help="skip files larger than this (default %d)" % DEFAULT_MAX_BYTES)
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--version", action="version", version="trojansrc " + __version__)
    return p


def public(f):
    return {k: v for k, v in f.items() if not k.startswith("_")}


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.max_bytes < 1:
        print("trojansrc: --max-bytes must be positive", file=sys.stderr)
        return 2
    ignore_exts = parse_exts(args.ignore_ext)
    skipped = []
    all_findings = []
    scanned = 0
    for p in args.paths:
        if p != "-" and not os.path.lexists(p):
            print("trojansrc: no such file or directory: %s" % safe_text(p), file=sys.stderr)
            return 2
    previews = {}
    for target in args.paths:
        if target == "-":
            data = sys.stdin.buffer.read(args.max_bytes + 1)
            if len(data) > args.max_bytes:
                skipped.append({"path": "<stdin>", "reason": "larger than %d bytes" % args.max_bytes})
                continue
            text, reason = decode_source(data)
            if text is None:
                skipped.append({"path": "<stdin>", "reason": reason})
                continue
            findings, text_used = scan_text(text, "<stdin>"), text
            scanned += 1
            files = [("<stdin>", findings, text_used)]
        else:
            files = []
            for full in iter_files([target], ignore_exts, skipped, DEFAULT_MAX_FILES):
                findings, reason, text_used = scan_file(full, args.max_bytes, safe_text(full))
                if reason:
                    skipped.append({"path": safe_text(full), "reason": reason})
                    continue
                scanned += 1
                files.append((full, findings, text_used))
        for full, findings, text_used in files:
            keep = [f for f in findings if SEV_RANK[f["severity"]] >= SEV_RANK[args.min_severity]]
            if args.fix_preview and keep:
                lines = text_used.split("\n")
                for f in keep:
                    f["preview"] = preview_line(lines, f["line"], f["_cols"])
            for f in keep:
                f["path"] = safe_text(full) if full != "<stdin>" else "<stdin>"
            all_findings.extend(keep)
    summary = {"files_scanned": scanned, "files_skipped": len(skipped), "findings": len(all_findings)}
    if args.json:
        print(json.dumps({"tool": "trojansrc", "version": __version__,
                          "findings": [public(f) for f in all_findings],
                          "skipped": skipped, "summary": summary}, indent=2, ensure_ascii=True))
    else:
        last_preview = None
        for f in all_findings:
            print("%s:%d:%d: %s %s %s %s [%s] %s" % (
                f["path"], f["line"], f["col"], f["severity"].upper(), f["code"],
                f["codepoint"], f["name"], f["context"], f["message"]))
            if args.fix_preview and (f["path"], f["line"]) != last_preview:
                print("    | " + f["preview"])
                last_preview = (f["path"], f["line"])
        for s in skipped:
            print("skipped %s: %s" % (s["path"], s["reason"]))
        print("%d file(s) scanned, %d skipped, %d finding(s)" % (scanned, len(skipped), len(all_findings)))
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
