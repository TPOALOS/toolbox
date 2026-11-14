#!/usr/bin/env python3
"""csvguard: scan CSV/TSV files for spreadsheet formula injection (CSV injection).

A cell that starts with = + - @ (or tab / carriage return) can be executed as a formula
when the file is opened in Excel, LibreOffice or Google Sheets.  csvguard reports such
cells with their coordinates and can write a neutralised copy (leading apostrophe).

The input is only read, never executed and never modified.  Output files are created
atomically and never overwrite an existing path.

Exit codes: 0 clean, 1 findings, 2 usage or input error.
"""
import argparse
import codecs
import errno
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata

__version__ = "1.0.0"

MIB = 1024 * 1024
DEFAULT_MAX_BYTES = 128 * MIB
DEFAULT_MAX_CELL = 32767            # Excel's own cell limit; longer cells get a LOW finding
DEFAULT_MAX_FINDINGS = 10000

SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

TRIGGERS = "=+-@\t\r"

# Plain numbers: -5, +1.5, -.5, 1e-3, -5%, -1,234.50, -5,5 (decimal comma)
NUMERIC_RE = re.compile(
    r"^[+-]?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:[.,]\d+)?|\.\d+)(?:[eE][+-]?\d+)?%?$")

DANGEROUS_FUNC_RE = re.compile(
    r"\b(HYPERLINK|IMPORTXML|IMPORTHTML|IMPORTDATA|IMPORTFEED|IMPORTRANGE|WEBSERVICE|FILTERXML|"
    r"EXEC|CALL|REGISTER(?:\.ID)?|RTD|DDEAUTO|DDE|SHELL|IMAGE|OPENURL)\s*\(", re.IGNORECASE)
DDE_RE = re.compile(r"[A-Za-z0-9_.\\/:-]+\s*\|[^!|]*!|\bDDEAUTO\b|\bDDE\s*\(", re.IGNORECASE)
SAFE_SIGN_TEXT_RE = re.compile(r"^[A-Za-z0-9 ._\-]*$")


class InputError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def safe(text, limit=80):
    out = []
    for ch in str(text):
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif o < 32 or o == 127 or 0x80 <= o <= 0x9F or unicodedata.category(ch) == "Cf" \
                or 0xD800 <= o <= 0xDFFF:
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o if o < 0x10000 else "\\U%08x" % o)
        else:
            out.append(ch)
        if len(out) >= limit:
            out.append("...")
            break
    return "".join(out)


def col_letters(n):
    """1 -> A, 27 -> AA (spreadsheet column name)."""
    s = ""
    while n > 0:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def parse_size(text):
    m = re.match(r"^\s*(\d+)\s*([kKmMgG]?)[bB]?\s*$", text)
    if not m:
        raise argparse.ArgumentTypeError("bad size %r (use e.g. 64M, 1G, 1048576)" % text)
    return int(m.group(1)) * {"": 1, "k": 1024, "m": MIB, "g": 1024 * MIB}[m.group(2).lower()]


def positive_int(text):
    try:
        v = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("not an integer: %r" % text)
    if v < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return v


def delimiter_arg(text):
    names = {"comma": ",", "tab": "\t", "semicolon": ";", "pipe": "|", "auto": "auto"}
    if text in names:
        return names[text]
    if len(text) == 1 and text not in '"\r\n':
        return text
    raise argparse.ArgumentTypeError("delimiter must be auto, comma, tab, semicolon, pipe or one character")


# ---------------------------------------------------------------- decoding

BOMS = [
    (codecs.BOM_UTF32_LE, "utf-32-le", "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32-be", "utf-32"),
    (codecs.BOM_UTF8, "utf-8", "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16-le", "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16-be", "utf-16"),
]


def decode_bytes(data, forced=None):
    """Return (text, codec, bom_bytes, label). Round-trips exactly via encode_text."""
    for bom, codec, label in BOMS:
        if data.startswith(bom):
            try:
                return data[len(bom):].decode(codec), codec, bom, label
            except UnicodeDecodeError as e:
                raise InputError("file has a %s BOM but is not valid %s: %s" % (label, label, e.reason))
    if forced:
        try:
            return data.decode(forced), forced, b"", forced
        except UnicodeDecodeError as e:
            raise InputError("cannot decode as %s: %s" % (forced, e.reason))
    try:
        return data.decode("utf-8"), "utf-8", b"", "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1", b"", "latin-1 (fallback, input is not valid UTF-8)"


def encode_text(text, codec, bom):
    return bom + text.encode(codec)


# ---------------------------------------------------------------- classification

def is_numeric(v):
    return bool(NUMERIC_RE.match(v.strip()))


def _strippable(ch):
    if ch.isspace() or ch == '"':
        return True
    o = ord(ch)
    return o < 32 or o == 127 or 0x80 <= o <= 0x9F or unicodedata.category(ch) == "Cf"


def classify(v, strict):
    """Return (rule, severity, detail) for one cell value, or None if it looks safe."""
    if not v:
        return None
    c = v[0]
    direct = c in TRIGGERS
    if not direct and (c.isalnum() or not _strippable(c)):
        return None
    i = 0
    n = len(v)
    while i < n and _strippable(v[i]):
        i += 1
    core = v[i:]
    if not core or core[0] not in "=+-@":
        # nothing but whitespace/quotes/hidden characters, or a tab/CR then plain text
        if direct:
            return ("tab-cr-prefix", "MEDIUM",
                    "starts with a %s character" % ("tab" if c == "\t" else "carriage return"))
        return None
    prefix_desc = None if (i == 0) else "preceded by %d hidden/whitespace/quote character(s)" % i
    head = core[:4096]
    if DDE_RE.search(head):
        return ("dde", "HIGH", "DDE pattern: can launch a program when the file is opened")
    m = DANGEROUS_FUNC_RE.search(head)
    if m:
        return ("dangerous-function", "HIGH",
                "formula calls %s(), which can reach the network or run code" % m.group(1).upper())
    if prefix_desc:
        if direct:
            return ("tab-cr-prefix", "MEDIUM", "starts with a %s character, then %r"
                    % ("tab" if c == "\t" else "carriage return", core[0]))
        if core[0] in "+-" and is_numeric(core):
            return None if not strict else ("numeric-sign-prefix", "LOW", "plain number with sign (%s)" % prefix_desc)
        return ("obfuscated-prefix", "MEDIUM",
                "formula trigger %r %s" % (core[0], prefix_desc))
    if c in "+-":
        if is_numeric(v):
            if strict:
                return ("numeric-sign-prefix", "LOW", "plain number with a leading %r" % c)
            return None
        if SAFE_SIGN_TEXT_RE.match(v[1:4096]):
            return ("sign-prefixed-text", "LOW", "starts with %r; spreadsheets may try to parse it as a formula" % c)
        return ("formula-prefix", "MEDIUM", "starts with %r followed by formula-like text" % c)
    return ("formula-prefix", "MEDIUM", "starts with %r, evaluated as a formula by spreadsheets" % c)


# ---------------------------------------------------------------- parsing

class LineTracker(object):
    """Monotonic line-number lookup for text offsets (CRLF, LF and lone CR each end a line)."""

    def __init__(self, text):
        self.text = text
        self.pos = 0
        self.line = 1

    def at(self, pos):
        if pos > self.pos:
            t = self.text
            self.line += t.count("\n", self.pos, pos) + \
                (t.count("\r", self.pos, pos) - t.count("\r\n", self.pos, pos))
            self.pos = pos
        return self.line


def sniff_delimiter(text, path):
    """Pick comma, tab or semicolon by consistency across the first lines.

    Pipe is never auto-detected (formulas like =cmd|... contain pipes); use --delimiter pipe."""
    if path and path.lower().endswith((".tsv", ".tab")):
        return "\t"
    sample = text[:65536]
    cands = ",\t;"
    lines = []
    cur = dict.fromkeys(cands, 0)
    in_q = False
    seen = False
    for ch in sample:
        if ch == '"':
            in_q = not in_q
            seen = True
        elif not in_q and ch in "\r\n":
            if seen or any(cur.values()):
                lines.append(cur)
            cur = dict.fromkeys(cands, 0)
            seen = False
            if len(lines) >= 10:
                break
        elif not in_q and ch in cands:
            cur[ch] += 1
    if not lines and any(cur.values()):
        lines.append(cur)
    best, best_n = ",", 0
    for d in cands:
        counts = [ln[d] for ln in lines]
        if counts and min(counts) > 0 and sum(counts) > best_n:
            best, best_n = d, sum(counts)
    return best


def parse_cells(text, delim, max_cell, callback):
    """Walk every cell. callback(row, col, value, insert_at, length, record_start).

    `insert_at` is the text offset where a neutralising apostrophe goes (just after the
    opening quote for quoted cells). `value` is truncated to max_cell + 1 characters.
    Returns (rows, max_cols, cells, unterminated)."""
    n = len(text)
    special = re.compile("[" + re.escape(delim) + r"\r\n]")
    pos = 0
    row = 0
    max_cols = 0
    cells = 0
    unterminated = False
    cap = max_cell + 1
    while pos < n:
        row += 1
        col = 0
        rec_start = pos
        while True:
            col += 1
            cells += 1
            if pos < n and text[pos] == '"':
                pos += 1
                insert_at = pos
                parts = []
                stored = 0
                total = 0
                while True:
                    q = text.find('"', pos)
                    if q == -1:
                        seg = text[pos:]
                        pos = n
                        unterminated = True
                        parts.append(seg[:max(0, cap - stored)])
                        total += len(seg)
                        break
                    if text.startswith('"', q + 1):
                        seg_end = q + 1
                        nxt = q + 2
                    else:
                        seg_end = q
                        nxt = q + 1
                    seg = text[pos:seg_end]
                    total += len(seg)
                    if stored < cap:
                        parts.append(seg[:cap - stored])
                        stored += len(parts[-1])
                    pos = nxt
                    if seg_end == q:
                        break
                # lenient: characters between the closing quote and the delimiter belong to the cell
                m = special.search(text, pos)
                end = m.start() if m else n
                if end > pos:
                    seg = text[pos:end]
                    total += len(seg)
                    if stored < cap:
                        parts.append(seg[:cap - stored])
                    pos = end
                value = "".join(parts)
            else:
                m = special.search(text, pos)
                end = m.start() if m else n
                insert_at = pos
                total = end - pos
                value = text[pos:min(end, pos + cap)]
                pos = end
            callback(row, col, value, insert_at, total, rec_start)
            if pos >= n:
                break
            ch = text[pos]
            if ch == delim:
                pos += 1
                if pos >= n:      # trailing delimiter at EOF: one more empty cell
                    col += 1
                    cells += 1
                    break
                continue
            # record terminator
            if ch == "\r" and text.startswith("\n", pos + 1):
                pos += 2
            else:
                pos += 1
            break
        if col > max_cols:
            max_cols = col
    return row, max_cols, cells, unterminated


# ---------------------------------------------------------------- scanning

def scan_text(text, path, opts):
    delim = opts.delimiter
    if delim == "auto":
        delim = sniff_delimiter(text, path)
    findings = []
    state = {"dropped": 0, "total": 0}
    tracker = LineTracker(text)

    def add(rule, sev, row, col, value, length, detail, rec_start, sanitize):
        state["total"] += 1
        if len(findings) >= opts.max_findings:
            state["dropped"] += 1
            return
        findings.append({
            "rule": rule, "severity": sev, "row": row, "col": col,
            "cell": "%s%d" % (col_letters(col), row),
            "line": tracker.at(rec_start),
            "snippet": safe(value),
            "length": length,
            "detail": detail,
        })

    insert_offsets = []

    def cb(row, col, value, insert_at, length, rec_start):
        if length > opts.max_cell:
            add("oversized-cell", "LOW", row, col, value, length,
                "cell is %d characters (limit %d); may crash or be truncated by importers" % (length, opts.max_cell),
                rec_start, False)
        res = classify(value, opts.strict)
        if res:
            rule, sev, detail = res
            add(rule, sev, row, col, value, length, detail, rec_start, True)
            insert_offsets.append(insert_at)

    rows, max_cols, cells, unterminated = parse_cells(text, delim, opts.max_cell, cb)
    if unterminated:
        state["total"] += 1
        findings.append({"rule": "unterminated-quote", "severity": "LOW", "row": rows, "col": None,
                         "cell": None, "line": None, "snippet": "", "length": 0,
                         "detail": "a quoted cell is never closed; the rest of the file was read as one cell"})
    return {
        "delimiter": delim, "rows": rows, "max_columns": max_cols, "cells": cells,
        "findings": findings, "dropped_findings": state["dropped"],
        "finding_total": state["total"], "_inserts": insert_offsets,
    }


def sanitize_text(text, offsets):
    if not offsets:
        return text
    out = []
    last = 0
    for off in sorted(set(offsets)):
        out.append(text[last:off])
        out.append("'")
        last = off
    out.append(text[last:])
    return "".join(out)


def read_input(path, max_bytes):
    if path == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise InputError("input exceeds --max-bytes (%d)" % max_bytes)
        return data, None
    try:
        st = os.stat(path)
    except OSError as e:
        raise InputError("cannot open: %s" % (e.strerror or e.__class__.__name__))
    if not stat.S_ISREG(st.st_mode):
        raise InputError("not a regular file")
    if st.st_size > max_bytes:
        raise InputError("file is %d bytes, over --max-bytes (%d)" % (st.st_size, max_bytes))
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes + 1)
    except OSError as e:
        raise InputError("cannot read: %s" % (e.strerror or e.__class__.__name__))
    if len(data) > max_bytes:
        raise InputError("file grew past --max-bytes while reading")
    return data, st


def write_new_file_atomic(out_path, payload, mode):
    """Create out_path atomically; refuse if anything already exists there."""
    if os.path.lexists(out_path):
        raise InputError("refusing to overwrite existing path: %s" % safe(out_path))
    d = os.path.dirname(os.path.abspath(out_path))
    try:
        fd, tmp = tempfile.mkstemp(prefix=".csvguard-", suffix=".tmp", dir=d)
    except OSError as e:
        raise InputError("cannot create output: %s" % (e.strerror or e.__class__.__name__))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        try:
            os.link(tmp, out_path)      # atomic and fails if out_path exists
        except FileExistsError:
            raise InputError("refusing to overwrite existing path: %s" % safe(out_path))
        except OSError as e:
            if e.errno in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EACCES, errno.ENOSYS):
                if os.path.lexists(out_path):
                    raise InputError("refusing to overwrite existing path: %s" % safe(out_path))
                os.rename(tmp, out_path)
                tmp = None
            else:
                raise InputError("cannot create output: %s" % (e.strerror or e.__class__.__name__))
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def same_file(a, b):
    try:
        if os.path.exists(b):
            return os.path.samefile(a, b)
    except OSError:
        pass
    return os.path.realpath(a) == os.path.realpath(b)


def check_file(path, opts):
    rep = {"path": path, "encoding": None, "delimiter": None, "rows": 0, "max_columns": 0,
           "cells": 0, "findings": [], "dropped_findings": 0, "finding_total": 0,
           "sanitized_to": None, "error": None}
    try:
        data, st = read_input(path, opts.max_bytes)
        if opts.sanitize and path != "-" and same_file(path, opts.sanitize):
            raise InputError("--sanitize output must not be the input file")
        text, codec, bom, label = decode_bytes(data, opts.encoding)
        rep["encoding"] = label
        res = scan_text(text, path, opts)
        offsets = res.pop("_inserts")
        for k in ("delimiter", "rows", "max_columns", "cells", "findings", "dropped_findings", "finding_total"):
            rep[k] = res[k]
        if opts.sanitize:
            clean = sanitize_text(text, offsets)
            mode = 0o644
            if st is not None:
                mode = st.st_mode & 0o666 or 0o600
            write_new_file_atomic(opts.sanitize, encode_text(clean, codec, bom), mode)
            rep["sanitized_to"] = opts.sanitize
    except InputError as e:
        rep["error"] = str(e)
    except MemoryError:
        rep["error"] = "out of memory"
    return rep


# ---------------------------------------------------------------- CLI

def render_text(reports, out):
    for rep in reports:
        if rep["error"]:
            out.write("%s: ERROR %s\n" % (safe(rep["path"], 200), safe(rep["error"], 300)))
            continue
        d = rep["delimiter"]
        out.write("%s: %d rows, up to %d columns, %s, delimiter %s\n" % (
            safe(rep["path"], 200), rep["rows"], rep["max_columns"], rep["encoding"],
            {"\t": "tab", ",": "comma", ";": "semicolon", "|": "pipe"}.get(d, repr(d))))
        if not rep["findings"]:
            out.write("  clean\n")
        for f in rep["findings"]:
            where = "%s (row %s, col %s)" % (f["cell"], f["row"], f["col"]) if f["cell"] else "-"
            out.write("  %-6s %-20s %-18s %s\n" % (f["severity"], f["rule"], where, safe(f["snippet"], 60)))
            out.write("         %s\n" % safe(f["detail"], 200))
        if rep["dropped_findings"]:
            out.write("  ... %d more findings not shown (--max-findings)\n" % rep["dropped_findings"])
        if rep["sanitized_to"]:
            out.write("  sanitized copy written to %s\n" % safe(rep["sanitized_to"], 200))


def build_parser():
    p = argparse.ArgumentParser(
        prog="csvguard",
        description="Scan CSV/TSV files for spreadsheet formula injection; optionally write a neutralised copy.",
        epilog="Exit codes: 0 clean, 1 findings, 2 usage or input error.")
    p.add_argument("files", nargs="+", metavar="FILE", help="CSV/TSV file, or - for stdin")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--sanitize", metavar="OUT",
                   help="write a copy with a leading apostrophe on every flagged cell (never overwrites; one input only)")
    p.add_argument("--strict", action="store_true",
                   help="also flag plainly numeric cells such as -5 or +1.5")
    p.add_argument("--delimiter", type=delimiter_arg, default="auto",
                   help="auto (default; .tsv means tab), comma, tab, semicolon, pipe, or one character")
    p.add_argument("--encoding", default=None,
                   help="text encoding when there is no BOM (default: UTF-8, falling back to Latin-1)")
    p.add_argument("--max-bytes", type=parse_size, default=DEFAULT_MAX_BYTES,
                   help="refuse files larger than this (default 128M)")
    p.add_argument("--max-cell", type=positive_int, default=DEFAULT_MAX_CELL,
                   help="flag cells longer than N characters (default 32767)")
    p.add_argument("--max-findings", type=positive_int, default=DEFAULT_MAX_FINDINGS,
                   help="keep at most N findings per file in the report (default 10000)")
    p.add_argument("--version", action="version", version="csvguard " + __version__)
    return p


def main(argv=None):
    parser = build_parser()
    try:
        opts = parser.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    if opts.encoding:
        try:
            codecs.lookup(opts.encoding)
        except LookupError:
            sys.stderr.write("csvguard: unknown encoding %r\n" % opts.encoding)
            return 2
    if opts.sanitize and len(opts.files) != 1:
        sys.stderr.write("csvguard: --sanitize needs exactly one input file\n")
        return 2
    reports = [check_file(p, opts) for p in opts.files]
    code = 2 if any(r["error"] for r in reports) else (1 if any(r["findings"] for r in reports) else 0)
    if opts.json:
        json.dump({"tool": "csvguard", "version": __version__, "exit_code": code, "files": reports},
                  sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_text(reports, sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main())
