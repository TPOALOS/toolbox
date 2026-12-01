#!/usr/bin/env python3
"""iocgrep: search logs and files for indicators of compromise (read-only).

Exit codes: 0 no indicator found, 1 at least one indicator found, 2 usage or input error.
Standard library only. Never executes, imports or follows anything found in the inspected data.
"""
import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
import zlib
from urllib.parse import urlsplit

__version__ = "1.0.0"

MAX_INDICATOR_FILE = 50 * 1024 * 1024
MAX_INDICATOR_LEN = 4096
MAX_LINE = 1024 * 1024
CHUNK = 64 * 1024
BINARY_PROBE = 8192
MAX_DEPTH = 100
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
TYPE_PREFIXES = {"ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "hash", "email"}

_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def sanitize(text):
    """Make text safe to print: control characters and lone surrogates become \\xNN / \\uNNNN."""
    def rep(m):
        c = ord(m.group(0))
        return "\\x%02x" % c if c < 256 else "\\u%04x" % c
    return _CTRL.sub(rep, text)


# --------------------------------------------------------------------------- indicators

_REFANG = [
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"[\[\(\{]\s*\.\s*[\]\)\}]"), "."),
    (re.compile(r"[\[\(\{]\s*dot\s*[\]\)\}]", re.I), "."),
    (re.compile(r"[\[\(\{]\s*/\s*[\]\)\}]"), "/"),
    (re.compile(r"[\[\(\{]\s*@\s*[\]\)\}]"), "@"),
    (re.compile(r"[\[\(\{]\s*at\s*[\]\)\}]", re.I), "@"),
    (re.compile(r"\\\."), "."),
]
_SCHEME_FIX = re.compile(r"^(?:hxxp|h\*\*p|hxtp)(s?)://", re.I)
_FTP_FIX = re.compile(r"^fxp(s?)://", re.I)


def refang(text):
    """Undo common defanging (hxxp://, example[.]com, 1.2[.]3.4, user[at]example.com)."""
    for rx, sub in _REFANG:
        text = rx.sub(sub, text)
    text = _SCHEME_FIX.sub(lambda m: "http%s://" % m.group(1), text)
    text = _FTP_FIX.sub(lambda m: "ftp%s://" % m.group(1), text)
    return text


_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_EMAIL = re.compile(r"^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$")
_HEX = re.compile(r"^[0-9a-f]+$")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


class Indicator(object):
    __slots__ = ("kind", "value", "obj", "algo")

    def __init__(self, kind, value, obj=None, algo=None):
        self.kind = kind
        self.value = value
        self.obj = obj
        self.algo = algo

    @property
    def key(self):
        return (self.kind, self.value)


def _parse_ip(text):
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", text):
        if any(len(p) > 1 and p[0] == "0" for p in text.split(".")):
            raise ValueError("leading zeros")
        return ipaddress.IPv4Address(text)
    if ":" in text:
        return ipaddress.IPv6Address(text)
    raise ValueError("not an IP")


def _norm_domain(text):
    d = text.strip().lower()
    if d.startswith("*."):
        d = d[2:]
    d = d.rstrip(".")
    try:
        d.encode("ascii")
    except UnicodeEncodeError:
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("bad internationalised domain")
    if len(d) > 253:
        raise ValueError("domain too long")
    labels = d.split(".")
    if len(labels) < 2:
        raise ValueError("needs at least two labels")
    for lab in labels:
        if not _LABEL.match(lab):
            raise ValueError("bad domain label")
    if labels[-1].isdigit():
        raise ValueError("numeric top-level label")
    return d


def _norm_url(text):
    if not _SCHEME.match(text):
        text = "http://" + text
    parts = urlsplit(text)
    if not parts.netloc:
        raise ValueError("url without host")
    host = parts.hostname
    if host is None:
        raise ValueError("url without host")
    netloc = parts.netloc.rsplit("@", 1)[-1].lower()
    path = parts.path or ""
    needle = netloc + path + ("?" + parts.query if parts.query else "")
    return parts.scheme.lower() + "://" + needle, needle, host.lower()


def parse_indicator(raw):
    """Return an Indicator for one cleaned (comment-free, single-token) entry or raise ValueError."""
    forced = None
    m = re.match(r"^([A-Za-z0-9]+):(.*)$", raw)
    if m and m.group(1).lower() in TYPE_PREFIXES:
        forced = m.group(1).lower()
        raw = m.group(2)
    value = refang(raw.strip())
    if not value:
        raise ValueError("empty value")
    if len(value) > MAX_INDICATOR_LEN:
        raise ValueError("too long")
    low = value.lower()

    def check(kind):
        return forced is None or forced == kind or (forced == "hash" and kind in ("md5", "sha1", "sha256"))

    if _SCHEME.match(low) and check("url"):
        norm, needle, host = _norm_url(value)
        return Indicator("url", norm, (needle.lower(), host))
    if forced == "url":
        norm, needle, host = _norm_url(value)
        return Indicator("url", norm, (needle.lower(), host))
    if forced in (None, "ip", "cidr"):
        if "/" in low and forced in (None, "cidr") and re.match(r"^[0-9a-f:.]+/\d{1,3}$", low):
            net = ipaddress.ip_network(low, strict=False)
            return Indicator("cidr", str(net), net)
        if forced != "cidr":
            try:
                ip = _parse_ip(low)
                return Indicator("ip", str(ip), ip)
            except ValueError:
                if forced == "ip":
                    raise ValueError("not a valid IP address")
        elif forced == "cidr":
            raise ValueError("not a valid CIDR")
    if forced in (None, "md5", "sha1", "sha256", "hash") and _HEX.match(low) and len(low) in HASH_LENGTHS:
        algo = HASH_LENGTHS[len(low)]
        if check(algo):
            return Indicator(algo, low, None, algo)
        raise ValueError("hash length does not match type")
    if forced in ("md5", "sha1", "sha256", "hash"):
        raise ValueError("not a valid hash")
    if forced in (None, "email") and "@" in low:
        if _EMAIL.match(low):
            return Indicator("email", low)
        raise ValueError("not a valid e-mail address")
    if forced == "email":
        raise ValueError("not a valid e-mail address")
    if forced in (None, "domain"):
        if "/" in low and forced is None:
            norm, needle, host = _norm_url(value)
            return Indicator("url", norm, (needle.lower(), host))
        return Indicator("domain", _norm_domain(low))
    raise ValueError("unrecognised indicator")


def load_indicators(path):
    """Read an indicator file. Returns (indicators, skipped) where skipped is a list of dicts."""
    size = os.stat(path).st_size
    if size > MAX_INDICATOR_FILE:
        raise ValueError("indicator file larger than %d bytes" % MAX_INDICATOR_FILE)
    with open(path, "rb") as fh:
        data = fh.read(MAX_INDICATOR_FILE + 1)
    text = data.decode("utf-8-sig", errors="replace")
    seen = set()
    out = []
    skipped = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        try:
            ind = parse_indicator(token)
        except (ValueError, UnicodeError) as exc:
            skipped.append({"line": n, "text": sanitize(token[:80]), "reason": str(exc)})
            continue
        if ind.key in seen:
            continue
        seen.add(ind.key)
        out.append(ind)
    return out, skipped


# --------------------------------------------------------------------------- matching

_V4 = re.compile(r"(?<!\w)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\w)(?!\.\d)")
_V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
_HOSTTOK = re.compile(r"(?<![a-z0-9_-])[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
_MAILTOK = re.compile(r"(?<![a-z0-9._%+'-])[a-z0-9._%+'-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}")
_HASHTOK = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
_URL_LEFT_BAD = set("abcdefghijklmnopqrstuvwxyz0123456789.@_-")
_URL_RIGHT_BAD = set("abcdefghijklmnopqrstuvwxyz0123456789_%~-")


def _lower(line):
    low = line.lower()
    if len(low) != len(line):
        low = "".join(c.lower() if "A" <= c <= "Z" else c for c in line)
    return low


class Matcher(object):
    def __init__(self, indicators, exact=False):
        self.exact = exact
        self.ips = {}
        self.cidrs = []
        self.domains = {}
        self.emails = {}
        self.hashes = {}
        self.url_by_host = {}
        self.url_slow = []
        for ind in indicators:
            k = ind.kind
            if k == "ip":
                self.ips.setdefault(ind.obj, []).append(ind)
            elif k == "cidr":
                self.cidrs.append(ind)
            elif k == "domain":
                self.domains.setdefault(ind.value, []).append(ind)
            elif k == "email":
                self.emails.setdefault(ind.value, []).append(ind)
            elif k in ("md5", "sha1", "sha256"):
                self.hashes.setdefault(ind.value, []).append(ind)
            elif k == "url":
                needle, host = ind.obj
                if re.match(r"^[a-z0-9_.-]+$", host):
                    self.url_by_host.setdefault(host, []).append(ind)
                else:
                    self.url_slow.append(ind)
        self.need_tokens = bool(self.domains or self.url_by_host)
        self._cidr_cache = {}

    def _ip_hits(self, ip):
        hits = list(self.ips.get(ip, ()))
        if self.cidrs:
            cached = self._cidr_cache.get(ip)
            if cached is None:
                cached = [c for c in self.cidrs
                          if c.obj.version == ip.version and ip in c.obj]
                if len(self._cidr_cache) > 100000:
                    self._cidr_cache.clear()
                self._cidr_cache[ip] = cached
            hits.extend(cached)
        return hits

    def scan_line(self, line):
        """Return a list of (Indicator, start, end, matched_text) for one line."""
        res = []
        if self.ips or self.cidrs:
            if "." in line:
                for m in _V4.finditer(line):
                    try:
                        parts = m.group(1).split(".")
                        if any(len(p) > 1 and p[0] == "0" for p in parts):
                            continue
                        ip = ipaddress.IPv4Address(m.group(1))
                    except ValueError:
                        continue
                    for ind in self._ip_hits(ip):
                        res.append((ind, m.start(1), m.end(1), m.group(1)))
            if line.count(":") >= 2:
                for m in _V6.finditer(line):
                    cand = m.group(0)
                    if cand.count(":") < 2:
                        continue
                    nxt = line[m.end():m.end() + 1]
                    ip = None
                    for text in (cand, cand.rstrip(":."), cand.rstrip(".")):
                        try:
                            ip = ipaddress.IPv6Address(text)
                            cand = text
                            break
                        except ValueError:
                            continue
                    if ip is None or (nxt and (nxt.isalnum() or nxt == "_") and cand == m.group(0)):
                        continue
                    targets = [ip]
                    if ip.ipv4_mapped is not None:
                        targets.append(ip.ipv4_mapped)
                    for t in targets:
                        for ind in self._ip_hits(t):
                            res.append((ind, m.start(), m.start() + len(cand), cand))
        low = None
        if self.need_tokens or self.emails or self.url_slow:
            low = _lower(line)
        if self.need_tokens and "." in low:
            for m in _HOSTTOK.finditer(low):
                tok = m.group(0)
                labels = tok.split(".")
                if self.domains:
                    offset = 0
                    for i in range(len(labels) - 1):
                        if i > 0:
                            offset += len(labels[i - 1]) + 1
                            if self.exact:
                                break
                        suffix = tok[offset:]
                        for ind in self.domains.get(suffix, ()):
                            res.append((ind, m.start(), m.end(), tok))
                for ind in self.url_by_host.get(tok, ()):
                    pos = self._find_url(low, ind.obj[0], m.start())
                    if pos is not None:
                        res.append((ind, pos, pos + len(ind.obj[0]), line[pos:pos + len(ind.obj[0])]))
        for ind in self.url_slow:
            pos = self._find_url(low, ind.obj[0], 0)
            if pos is not None:
                res.append((ind, pos, pos + len(ind.obj[0]), line[pos:pos + len(ind.obj[0])]))
        if self.emails and "@" in low:
            for m in _MAILTOK.finditer(low):
                for ind in self.emails.get(m.group(0), ()):
                    res.append((ind, m.start(), m.end(), line[m.start():m.end()]))
        if self.hashes:
            for m in _HASHTOK.finditer(line):
                h = m.group(0)
                if len(h) in HASH_LENGTHS:
                    for ind in self.hashes.get(h.lower(), ()):
                        res.append((ind, m.start(), m.end(), h))
        return res

    @staticmethod
    def _find_url(low, needle, start_hint):
        start = max(0, start_hint - 1)
        while True:
            pos = low.find(needle, start)
            if pos < 0:
                return None
            left = low[pos - 1] if pos > 0 else ""
            end = pos + len(needle)
            right = low[end] if end < len(low) else ""
            ok_left = left == "" or left not in _URL_LEFT_BAD
            ok_right = right == "" or right not in _URL_RIGHT_BAD
            if ok_right and right == ".":
                after = low[end + 1:end + 2]
                if after and after.isalnum():
                    ok_right = False
            if ok_left and ok_right:
                return pos
            start = pos + 1


# --------------------------------------------------------------------------- redaction

_R_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_R_KV = re.compile(
    r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|authorization|auth|"
    r"session(?:id)?|sid|cookie|signature|sig)([\"']?\s*[:=]\s*[\"']?)(?!\*\*\*)[^\s&\"';,]+")
_R_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_R_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_R_AKIA = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_R_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def redact(text, keep_emails=()):
    text = _R_BEARER.sub(lambda m: m.group(1) + " ***", text)
    text = _R_KV.sub(lambda m: m.group(1) + m.group(2) + "***", text)
    text = _R_USERINFO.sub(lambda m: m.group(1) + "***:***@", text)
    text = _R_JWT.sub("***jwt***", text)
    text = _R_AKIA.sub("***key***", text)

    def mail(m):
        full = m.group(0)
        if full.lower() in keep_emails:
            return full
        local, dom = full.split("@", 1)
        return local[:1] + "***@" + dom
    return _R_EMAIL.sub(mail, text)


def make_snippet(line, start, end, context, keep_emails):
    a = max(0, start - context)
    b = min(len(line), end + context)
    piece = redact(line[a:b], keep_emails)
    piece = sanitize(piece.strip())
    return ("..." if a > 0 else "") + piece + ("..." if b < len(line) else "")


# --------------------------------------------------------------------------- file access

def _open_regular(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        return os.fdopen(fd, "rb"), st
    except Exception:
        os.close(fd)
        raise


def walk(paths, stats, errors):
    """Yield regular-file paths under the given paths. Symlinks are never followed."""
    for top in paths:
        try:
            st = os.lstat(top)
        except OSError as exc:
            raise ValueError("cannot access %s: %s" % (sanitize(top), exc.strerror or exc))
        if stat.S_ISLNK(st.st_mode):
            stats["symlinks_skipped"] += 1
            errors.append({"path": sanitize(top), "error": "symlink not followed"})
            continue
        if stat.S_ISREG(st.st_mode):
            yield top
            continue
        if not stat.S_ISDIR(st.st_mode):
            errors.append({"path": sanitize(top), "error": "not a regular file or directory"})
            continue
        stack = [(top, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                errors.append({"path": sanitize(d), "error": exc.strerror or str(exc)})
                continue
            subdirs = []
            for e in entries:
                try:
                    if e.is_symlink():
                        stats["symlinks_skipped"] += 1
                    elif e.is_dir(follow_symlinks=False):
                        if depth + 1 > MAX_DEPTH:
                            errors.append({"path": sanitize(e.path), "error": "max depth exceeded"})
                        else:
                            subdirs.append((e.path, depth + 1))
                    elif e.is_file(follow_symlinks=False):
                        yield e.path
                except OSError as exc:
                    errors.append({"path": sanitize(e.path), "error": exc.strerror or str(exc)})
            stack.extend(reversed(subdirs))


def iter_lines(read_chunk, max_line=MAX_LINE):
    """Yield (line_number, bytes). Over-long lines are split into max_line pieces."""
    buf = b""
    lineno = 1
    while True:
        chunk = read_chunk()
        if not chunk:
            break
        buf += chunk
        parts = buf.split(b"\n")
        buf = parts.pop()
        for p in parts:
            while len(p) > max_line:
                yield lineno, p[:max_line]
                p = p[max_line:]
            yield lineno, p
            lineno += 1
        while len(buf) > max_line:
            yield lineno, buf[:max_line]
            buf = buf[max_line:]
    if buf:
        yield lineno, buf


class FileResult(object):
    def __init__(self):
        self.status = "scanned"
        self.truncated = False
        self.error = None
        self.gzip = False
        self.lines = 0


def scan_file(path, matcher, max_bytes, on_match):
    """Scan one file. on_match(lineno, line_text, matches) is called for lines with matches."""
    res = FileResult()
    try:
        fh, st = _open_regular(path)
    except OSError as exc:
        res.status = "error"
        res.error = exc.strerror or str(exc)
        return res
    with fh:
        try:
            head2 = fh.read(2)
            fh.seek(0)
            raw = fh
            step = CHUNK
            if head2 == b"\x1f\x8b":
                res.gzip = True
                raw = gzip.GzipFile(fileobj=fh, mode="rb")
                step = 8192  # small reads so a truncated archive still yields what came before the damage
            state = {"total": 0}

            def read_chunk():
                remaining = max_bytes - state["total"]
                if remaining <= 0:
                    if raw.read(1):
                        res.truncated = True
                    return b""
                data = raw.read(min(step, remaining))
                state["total"] += len(data)
                return data

            first = read_chunk()
            if b"\x00" in first[:BINARY_PROBE]:
                res.status = "binary"
                return res
            pending = [first]

            def chunk_source():
                if pending:
                    return pending.pop()
                return read_chunk()

            for lineno, bline in iter_lines(chunk_source):
                res.lines = lineno
                if bline.endswith(b"\r"):
                    bline = bline[:-1]
                text = bline.decode("utf-8", errors="replace")
                found = matcher.scan_line(text)
                if found:
                    on_match(lineno, text, found)
        except (OSError, EOFError, zlib.error, ValueError) as exc:
            res.error = "%s: %s" % (type(exc).__name__, exc)
    return res


def hash_file(path, algos, max_bytes):
    """Return dict algo->hexdigest, None if over the size cap, raising OSError on failure."""
    fh, st = _open_regular(path)
    with fh:
        if st.st_size > max_bytes:
            return None
        hs = dict((a, hashlib.new(a)) for a in algos)
        total = 0
        while True:
            data = fh.read(1024 * 1024)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                return None
            for h in hs.values():
                h.update(data)
    return dict((a, h.hexdigest()) for a, h in hs.items())


# --------------------------------------------------------------------------- driver

def run(args):
    errors = []
    stats = {"files_scanned": 0, "files_binary": 0, "files_truncated": 0, "files_error": 0,
             "files_gzip": 0, "symlinks_skipped": 0, "lines_scanned": 0,
             "files_hashed": 0, "hash_files_skipped_size": 0}
    try:
        indicators, skipped = load_indicators(args.indicators)
    except (OSError, ValueError) as exc:
        raise ValueError("cannot read indicator file: %s" % (getattr(exc, "strerror", None) or exc))
    if not indicators:
        raise ValueError("no valid indicators in %s (%d skipped)" % (sanitize(args.indicators), len(skipped)))
    matcher = Matcher(indicators, exact=args.exact)
    keep_emails = set(ind.value for ind in indicators if ind.kind == "email")

    counts = dict((ind.key, {"hits": 0, "files": set()}) for ind in indicators)
    hits = []
    state = {"total": 0, "truncated": False}
    max_hits = args.max_hits
    own = None
    try:
        own = os.path.realpath(args.indicators)
    except OSError:
        pass
    max_bytes = int(args.max_size * 1024 * 1024)

    scan_paths = list(args.paths)
    for path in walk(scan_paths, stats, errors) if scan_paths else ():
        try:
            if own and os.path.realpath(path) == own:
                continue
        except OSError:
            pass
        shown = sanitize(path)

        def on_match(lineno, text, found, shown=shown):
            seen = set()
            for ind, s, e, matched in found:
                key = (ind.key, lineno, matched)
                if key in seen:
                    continue
                seen.add(key)
                c = counts[ind.key]
                c["hits"] += 1
                c["files"].add(shown)
                state["total"] += 1
                if max_hits and len(hits) >= max_hits:
                    state["truncated"] = True
                    continue
                rec = {"indicator": ind.value, "type": ind.kind, "file": shown, "line": lineno,
                       "match": sanitize(matched)}
                if args.context > 0:
                    rec["snippet"] = make_snippet(text, s, e, args.context, keep_emails)
                hits.append(rec)

        res = scan_file(path, matcher, max_bytes, on_match)
        stats["lines_scanned"] += res.lines
        if res.status == "binary":
            stats["files_binary"] += 1
        elif res.status == "error":
            stats["files_error"] += 1
            errors.append({"path": shown, "error": res.error})
        else:
            stats["files_scanned"] += 1
            if res.gzip:
                stats["files_gzip"] += 1
            if res.truncated:
                stats["files_truncated"] += 1
                errors.append({"path": shown, "error": "size cap reached, rest of file not scanned"})
            if res.error:
                errors.append({"path": shown, "error": res.error})

    hash_hits = []
    if args.hash_files:
        algos = sorted(set(ind.algo for ind in indicators if ind.algo))
        if not algos:
            raise ValueError("--hash-files given but the indicator list has no MD5/SHA1/SHA256 entries")
        by_digest = {}
        for ind in indicators:
            if ind.algo:
                by_digest[(ind.algo, ind.value)] = ind
        hmax = int(args.max_hash_size * 1024 * 1024)
        for path in walk(args.hash_files, stats, errors):
            shown = sanitize(path)
            try:
                digs = hash_file(path, algos, hmax)
            except OSError as exc:
                errors.append({"path": shown, "error": exc.strerror or str(exc)})
                continue
            if digs is None:
                stats["hash_files_skipped_size"] += 1
                errors.append({"path": shown, "error": "larger than --max-hash-size, not hashed"})
                continue
            stats["files_hashed"] += 1
            for algo, dig in digs.items():
                ind = by_digest.get((algo, dig))
                if ind is not None:
                    c = counts[ind.key]
                    c["hits"] += 1
                    c["files"].add(shown)
                    state["total"] += 1
                    hash_hits.append({"file": shown, "algorithm": algo, "digest": dig,
                                      "indicator": ind.value})

    return {
        "tool": "iocgrep", "version": __version__,
        "indicators_loaded": len(indicators),
        "indicators_skipped": skipped,
        "summary": dict(stats, hits=state["total"], hash_hits=len(hash_hits),
                        errors=len(errors), hits_listing_truncated=state["truncated"]),
        "indicators": [{"indicator": i.value, "type": i.kind, "hits": counts[i.key]["hits"],
                        "files": len(counts[i.key]["files"])} for i in indicators],
        "hits": hits,
        "hash_hits": hash_hits,
        "errors": errors,
    }


def render_text(report):
    out = []
    for h in report["hits"]:
        line = "%s:%d: %s %s" % (h["file"], h["line"], h["type"], h["indicator"])
        if h["match"].lower() != h["indicator"]:
            line += " (matched %s)" % h["match"]
        if h.get("snippet"):
            line += "  | " + h["snippet"]
        out.append(line)
    for h in report["hash_hits"]:
        out.append("%s: %s %s (file digest)" % (h["file"], h["algorithm"], h["digest"]))
    s = report["summary"]
    if s["hits_listing_truncated"]:
        out.append("... listing truncated by --max-hits; counts below are complete")
    out.append("")
    out.append("Summary")
    matched = [i for i in report["indicators"] if i["hits"]]
    for i in matched:
        out.append("  %5d hit(s) in %d file(s)  %s %s" % (i["hits"], i["files"], i["type"], i["indicator"]))
    out.append("  %d of %d indicators matched, %d total hit(s)" % (len(matched), report["indicators_loaded"], s["hits"]))
    out.append("  scanned %d file(s) (%d lines, %d gzip), skipped %d binary, %d symlink(s) not followed" % (
        s["files_scanned"], s["lines_scanned"], s["files_gzip"], s["files_binary"], s["symlinks_skipped"]))
    if s["files_hashed"] or s["hash_hits"]:
        out.append("  hashed %d file(s), %d digest match(es)" % (s["files_hashed"], s["hash_hits"]))
    if report["indicators_skipped"]:
        out.append("  %d indicator line(s) not understood" % len(report["indicators_skipped"]))
    return "\n".join(out)


def build_parser():
    p = argparse.ArgumentParser(
        prog="iocgrep",
        description="Search logs and text files for indicators of compromise. Read-only. "
                    "Exit 0 no hit, 1 hit, 2 usage/input error.")
    p.add_argument("indicators", help="indicator list file (one per line, # comments)")
    p.add_argument("paths", nargs="*", help="files or directories to scan")
    p.add_argument("--hash-files", action="append", metavar="PATH", default=[],
                   help="also hash files under PATH and report digests in the list (repeatable)")
    p.add_argument("--exact", action="store_true", help="domains match only the exact host, not subdomains")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--max-size", type=float, default=100.0, metavar="MB",
                   help="read at most this many MB per file (decompressed for gzip), default 100")
    p.add_argument("--max-hash-size", type=float, default=1024.0, metavar="MB",
                   help="skip hashing files larger than this, default 1024")
    p.add_argument("--max-hits", type=int, default=1000, metavar="N",
                   help="list at most N hits (counts stay complete), 0 = unlimited, default 1000")
    p.add_argument("--context", type=int, default=40, metavar="N",
                   help="characters of redacted context each side of a match, 0 = none, default 40")
    p.add_argument("--version", action="version", version="iocgrep " + __version__)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths and not args.hash_files:
        parser.error("give at least one path to scan or --hash-files PATH")
    if args.max_size <= 0 or args.max_hash_size <= 0 or args.max_hits < 0 or args.context < 0:
        parser.error("size, hit and context limits must be positive")
    try:
        report = run(args)
    except ValueError as exc:
        sys.stderr.write("iocgrep: %s\n" % exc)
        return 2
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(render_text(report) + "\n")
    for e in report["errors"]:
        sys.stderr.write("iocgrep: warning: %s: %s\n" % (e["path"], e["error"]))
    for s in report["indicators_skipped"]:
        sys.stderr.write("iocgrep: warning: indicator line %d skipped (%s): %s\n" % (s["line"], s["reason"], s["text"]))
    return 1 if report["summary"]["hits"] else 0


if __name__ == "__main__":
    sys.exit(main())
