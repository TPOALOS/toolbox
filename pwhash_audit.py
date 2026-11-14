#!/usr/bin/env python3
"""pwhash-audit: audit password-hash files without cracking anything.

Reads /etc/shadow-style files, Apache/nginx htpasswd files and generic
``user:hash`` lines. Identifies the hash scheme from its prefix and reports
weaknesses. It never prints a full hash, never cracks, never uses a wordlist,
never executes anything and never touches the network.

Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage or input error.
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile
import time

__version__ = "1.0.0"

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
MAX_LINE = 4096
MAX_NAME = 64

SERVICE_NAMES = {
    "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp",
    "proxy", "www-data", "www", "apache", "nginx", "httpd", "backup", "list", "irc",
    "gnats", "nobody", "messagebus", "sshd", "mysql", "mariadb", "postgres",
    "postgresql", "redis", "mongodb", "mongod", "git", "ftp", "tomcat", "jenkins",
    "docker", "postfix", "dovecot", "named", "bind", "ntp", "chrony", "avahi",
    "polkitd", "dbus", "rpc", "rpcuser", "nfsnobody", "operator", "adm", "halt",
    "shutdown", "squid", "elasticsearch", "kibana", "grafana", "prometheus",
    "node_exporter", "vcsa", "pulse", "colord", "lightdm", "gdm", "tss", "uuidd",
    "mosquitto", "memcache", "snmp", "unbound", "haproxy", "varnish", "systemd-coredump",
}
NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/nologin"}
LOCK_WORDS = {"LK", "NP", "*LK*", "*NP*", "NOLOGIN"}


class InputError(Exception):
    pass


def esc(s, limit=MAX_NAME):
    """Make an untrusted string safe to print (no control chars, bounded)."""
    out = []
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif o < 32 or o == 127 or 0x80 <= o < 0xa0 or o in (0x2028, 0x2029) or 0x202a <= o <= 0x202e or 0x2066 <= o <= 0x2069:
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o)
        else:
            out.append(ch)
    r = "".join(out)
    if len(r) > limit:
        r = r[: limit - 3] + "..."
    return r


# ---------------------------------------------------------------- schemes

_B64 = r"[./A-Za-z0-9]"
RE_BCRYPT = re.compile(r"^\$(2[abxy]?)\$(\d{2})\$(" + _B64 + r"{53})$")
RE_SHACRYPT = re.compile(r"^\$([56])\$(?:rounds=(\d+)\$)?([^$]{0,16})\$(" + _B64 + r"{43}|" + _B64 + r"{86})$")
RE_MD5CRYPT = re.compile(r"^\$1\$[^$]{0,8}\$" + _B64 + r"{22}$")
RE_APR1 = re.compile(r"^\$apr1\$[^$]{0,8}\$" + _B64 + r"{22}$")
RE_YESCRYPT = re.compile(r"^\$(y|gy)\$" + _B64 + r"+\$" + _B64 + r"+\$" + _B64 + r"+$")
RE_SCRYPT = re.compile(r"^\$7\$" + _B64 + r"{11,}[./A-Za-z0-9$]*$")
RE_ARGON = re.compile(r"^\$argon2(id|i|d)\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)\$[^$]+\$[^$]+$")
RE_SHA = re.compile(r"^\{SHA\}([A-Za-z0-9+/]{27}=)$")
RE_SSHA = re.compile(r"^\{SSHA\}([A-Za-z0-9+/]+={0,2})$")
RE_PHPASS = re.compile(r"^\$[PH]\$" + _B64 + r"{31}$")
RE_BSDI = re.compile(r"^_" + _B64 + r"{19}$")
RE_DES = re.compile(r"^" + _B64 + r"{13}$")
RE_HEX = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


def _tag(h):
    """Public, non-secret prefix used to build the masked display."""
    if h.startswith("$"):
        m = re.match(r"^\$[A-Za-z0-9]+\$", h)
        return m.group(0) if m else "$"
    if h.startswith("{"):
        m = re.match(r"^\{[A-Za-z0-9-]+\}", h)
        return m.group(0) if m else ""
    return ""


def scheme_of(h):
    """Describe a non-empty, non-locked hash string. Never returns the hash."""
    r = {"scheme": "unknown", "rating": "unknown", "params": {}, "valid": False, "salted": True, "tag": ""}

    def done(scheme, rating, valid=True, salted=True, **params):
        r.update(scheme=scheme, rating=rating, valid=valid, salted=salted, params=params, tag=_tag(h))
        return r

    if h.startswith("$2"):
        m = RE_BCRYPT.match(h)
        if m:
            cost = int(m.group(2))
            if m.group(1) == "2x":
                return done("bcrypt-2x", "broken", cost=cost)
            if m.group(1) == "2":
                return done("bcrypt-2", "weak", cost=cost)
            return done("bcrypt", "strong", cost=cost, variant=m.group(1))
        return done("bcrypt", "unknown", valid=False)
    if h.startswith("$5$") or h.startswith("$6$"):
        name = "sha256-crypt" if h[1] == "5" else "sha512-crypt"
        m = RE_SHACRYPT.match(h)
        if m:
            return done(name, "ok", rounds=int(m.group(2)) if m.group(2) else None)
        return done(name, "unknown", valid=False)
    if h.startswith("$1$"):
        return done("md5-crypt", "weak", valid=bool(RE_MD5CRYPT.match(h)))
    if h.startswith("$apr1$"):
        return done("apr1-md5", "weak", valid=bool(RE_APR1.match(h)))
    if h.startswith("$y$") or h.startswith("$gy$"):
        return done("yescrypt" if h[1] == "y" else "gost-yescrypt", "strong", valid=bool(RE_YESCRYPT.match(h)))
    if h.startswith("$7$"):
        return done("scrypt", "strong", valid=bool(RE_SCRYPT.match(h)))
    if h.startswith("$argon2"):
        m = RE_ARGON.match(h)
        if m:
            return done("argon2" + m.group(1), "strong", variant=m.group(1), memory_kib=int(m.group(3)),
                        time_cost=int(m.group(4)), parallelism=int(m.group(5)))
        return done("argon2", "unknown", valid=False)
    if h.startswith("$P$") or h.startswith("$H$"):
        return done("phpass", "weak", valid=bool(RE_PHPASS.match(h)))
    if h.startswith("$sha1$"):
        return done("sha1-crypt", "weak")
    if h.startswith("$md5$"):
        return done("sun-md5-crypt", "weak")
    if h.startswith("$3$"):
        return done("nt-hash", "broken", salted=False)
    if h.startswith("{SHA}"):
        m = RE_SHA.match(h)
        valid = False
        if m:
            try:
                valid = len(base64.b64decode(m.group(1), validate=True)) == 20
            except (binascii.Error, ValueError):
                valid = False
        return done("sha1-unsalted", "broken", valid=valid, salted=False)
    if h.startswith("{SSHA}"):
        m = RE_SSHA.match(h)
        valid = False
        if m:
            try:
                valid = len(base64.b64decode(m.group(1), validate=True)) > 20
            except (binascii.Error, ValueError):
                valid = False
        return done("sha1-salted", "weak", valid=valid)
    if h[:7].upper() in ("{PLAIN}",) or h[:11].upper() == "{CLEARTEXT}":
        return done("plaintext-marker", "broken", salted=False)
    if h.startswith("{CRYPT}"):
        inner = scheme_of(h[7:])
        inner["tag"] = "{CRYPT}" + inner["tag"]
        return inner
    if RE_BSDI.match(h):
        return done("bsdi-extended-des", "broken")
    if RE_DES.match(h):
        return done("des-crypt", "broken")
    if RE_HEX.match(h):
        return done("raw-hex-digest", "broken", salted=False, length=len(h))
    return r


def classify(field):
    """Return account password state for a hash field."""
    if field == "":
        return {"status": "empty", "scheme": "none", "inner": ""}
    if field in ("x", "*x"):
        return {"status": "placeholder", "scheme": "shadow-ref", "inner": ""}
    if field in LOCK_WORDS:
        return {"status": "locked", "scheme": "locked", "inner": ""}
    if field[0] in "!*":
        rest = field.lstrip("!*")
        if rest == "":
            return {"status": "locked", "scheme": "locked", "inner": ""}
        d = scheme_of(rest)
        if d["rating"] != "unknown" or d["valid"]:
            d.update(status="locked-hash", inner=rest)
            return d
        return {"status": "locked", "scheme": "locked", "inner": ""}
    d = scheme_of(field)
    d.update(status="hash", inner=field)
    return d


def mask_of(d):
    if d["status"] in ("empty", "locked", "placeholder"):
        return ""
    return (d["tag"] or "") + "****"


# ---------------------------------------------------------------- reading

def read_capped(path, max_bytes):
    """Return (bytes, truncated, stat_result or None, is_symlink)."""
    if path == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
        return data[:max_bytes], len(data) > max_bytes, None, False
    try:
        link = stat.S_ISLNK(os.lstat(path).st_mode)
        st = os.stat(path)
    except OSError as e:
        raise InputError("cannot stat: %s" % (e.strerror or "error"))
    if not stat.S_ISREG(st.st_mode):
        raise InputError("not a regular file")
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes + 1)
    except OSError as e:
        raise InputError("cannot read: %s" % (e.strerror or "error"))
    if b"\0" in data[:8192]:
        raise InputError("looks binary (NUL bytes), refusing to parse")
    return data[:max_bytes], len(data) > max_bytes, st, link


def parse_passwd(path, max_bytes):
    data, _, _, _ = read_capped(path, max_bytes)
    users = {}
    for raw in data.split(b"\n"):
        line = raw.decode("utf-8", "replace").rstrip("\r")
        f = line.split(":")
        if len(f) < 7 or not f[0] or line.startswith("#"):
            continue
        try:
            uid = int(f[2])
        except ValueError:
            continue
        users[f[0]] = {"uid": uid, "shell": f[6].strip()}
    return users


# ---------------------------------------------------------------- analysis

class Auditor:
    def __init__(self, opts):
        self.o = opts
        self.findings = []
        self.accounts = []
        self.files = []
        self.groups = {}
        self.key = os.urandom(16)
        self.passwd = {}

    def add(self, sev, code, msg, file=None, line=None, user=None):
        self.findings.append({
            "severity": sev, "code": code, "message": msg, "file": esc(file, 200) if file else None,
            "line": line, "user": esc(user) if user is not None else None,
        })

    def fp(self, inner):
        return hmac.new(self.key, inner.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:8]

    def is_service(self, user):
        if user in SERVICE_NAMES or user.startswith("systemd-") or (user.startswith("_") and len(user) > 1):
            return True
        p = self.passwd.get(user)
        if p and user != "root":
            if p["uid"] != 0 and p["uid"] < self.o.uid_min:
                return True
            if p["shell"] in NOLOGIN_SHELLS:
                return True
        return False

    def detect_format(self, path, lines):
        fmt = self.o.format
        if fmt != "auto":
            return fmt
        n9 = sum(1 for l in lines if l.count(":") == 8)
        if lines and n9 > 0 and n9 * 2 >= len(lines):
            return "shadow"
        base = os.path.basename(path).lower()
        if "htpasswd" in base:
            return "htpasswd"
        return "generic"

    def audit_file(self, path):
        entry = {"path": esc(path, 200), "format": None, "accounts": 0, "error": None, "truncated": False}
        self.files.append(entry)
        try:
            data, truncated, st, link = read_capped(path, self.o.max_bytes)
        except InputError as e:
            entry["error"] = str(e)
            return
        entry["truncated"] = truncated
        if truncated:
            self.add("low", "file-truncated", "file larger than --max-bytes (%d); only the first part was audited" % self.o.max_bytes, path)
        raw_lines = data.split(b"\n")
        if truncated and raw_lines:
            raw_lines = raw_lines[:-1]  # last line is probably cut
        recs = []
        for i, raw in enumerate(raw_lines, 1):
            if len(raw) > MAX_LINE:
                self.add("low", "malformed-line", "line longer than %d bytes skipped" % MAX_LINE, path, i)
                continue
            line = raw.decode("utf-8", "replace").rstrip("\r")
            if line.strip() == "" or line.lstrip().startswith("#"):
                continue
            recs.append((i, line))
        fmt = self.detect_format(path, [l for _, l in recs])
        entry["format"] = fmt
        if st is not None and not self.o.no_stat:
            self.check_perms(path, st, link, fmt)
        seen_users = {}
        for i, line in recs:
            if fmt == "shadow" and line[0] in "+-":
                continue  # NIS/compat markers
            f = line.split(":")
            if len(f) < 2 or f[0] == "":
                self.add("low", "malformed-line", "line is not user:hash (content not shown)", path, i)
                continue
            user, field = f[0], f[1]
            if fmt == "htpasswd" and len(f) > 2:
                self.add("low", "malformed-line", "htpasswd line has extra ':' fields", path, i, user)
            if fmt == "shadow" and len(f) != 9:
                self.add("low", "shadow-fields", "shadow record has %d fields, expected 9" % len(f), path, i, user)
            if user in seen_users:
                self.add("low", "duplicate-user", "user appears more than once (first on line %d)" % seen_users[user], path, i, user)
            else:
                seen_users[user] = i
            self.audit_account(path, i, user, field, f if fmt == "shadow" else None, fmt)
            entry["accounts"] += 1

    def check_perms(self, path, st, link, fmt):
        mode = stat.S_IMODE(st.st_mode)
        omode = "%04o" % mode
        if link:
            self.add("info", "symlink", "path is a symlink (target was audited)", path)
        if fmt == "shadow":
            if mode & 0o007:
                self.add("high", "perm-world-access", "mode %s gives access to everyone; shadow should be 0640 or tighter" % omode, path)
            if mode & 0o020:
                self.add("high", "perm-group-write", "mode %s lets the group modify the file" % omode, path)
            if mode & 0o111:
                self.add("low", "perm-executable", "mode %s has execute bits on a data file" % omode, path)
            if st.st_uid != 0:
                self.add("high", "owner-not-root", "owner uid is %d, shadow should be owned by root" % st.st_uid, path)
        else:
            if mode & 0o002:
                self.add("high", "perm-world-write", "mode %s: anyone can modify this credential file" % omode, path)
            if mode & 0o020:
                self.add("medium", "perm-group-write", "mode %s lets the group modify the file" % omode, path)
            if mode & 0o004:
                self.add("low", "perm-world-read", "mode %s: any local user can read the hashes (offline guessing)" % omode, path)

    def audit_account(self, path, i, user, field, shadow_fields, fmt):
        d = classify(field)
        status = d["status"]
        fp = self.fp(d["inner"]) if d["inner"] else ""
        self.accounts.append({
            "file": esc(path, 200), "line": i, "user": esc(user), "status": status,
            "scheme": d["scheme"], "mask": mask_of(d), "fp": fp,
        })
        A = (path, i, user)
        if status == "empty":
            self.add("critical", "empty-password", "empty password field: account has no password", *A)
            return
        if status == "placeholder":
            return
        if status == "locked":
            return
        locked = status == "locked-hash"
        if locked:
            self.add("info", "locked-hash-retained", "account is locked but a hash is kept (%s)" % d["scheme"], *A)
        else:
            self.check_account_policy(path, i, user, d, fmt)
        if d["rating"] == "unknown" and not d["valid"] and d["scheme"] == "unknown":
            self.unknown_hash(path, i, user, d["inner"], fmt)
        elif not d["valid"]:
            self.add("medium", "malformed-hash", "%s hash has a broken structure and would not verify" % d["scheme"], *A)
        if not locked:
            self.check_strength(path, i, user, d)
        if d["inner"]:
            self.groups.setdefault(d["inner"], []).append((path, i, user, d["salted"], d["scheme"], locked))
        if shadow_fields is not None and not locked:
            self.check_age(path, i, user, shadow_fields)

    def unknown_hash(self, path, i, user, h, fmt):
        A = (path, i, user)
        printable = all(32 < ord(c) < 127 for c in h)
        if printable and len(h) <= 32 and not h.startswith(("$", "{")):
            self.add("high", "plaintext-suspected",
                     "value matches no known hash format and is short; it may be a plaintext password (length %d)" % len(h), *A)
        else:
            self.add("medium", "unrecognized-hash", "value matches no known hash format (unsupported scheme or corrupt)", *A)

    def check_account_policy(self, path, i, user, d, fmt):
        A = (path, i, user)
        if user == "root" and fmt in ("shadow", "generic"):
            self.add("medium", "root-has-hash", "root has a usable password hash (%s); prefer a locked root and sudo" % d["scheme"], *A)
        if fmt == "shadow" and self.is_service(user) and user != "root":
            self.add("medium", "service-account-hash", "service account has a usable password hash (%s); lock it with '!' or '*'" % d["scheme"], *A)
        p = self.passwd.get(user)
        if p and p["uid"] == 0 and user != "root":
            self.add("high", "uid0-non-root", "account has uid 0 (equivalent to root) and a usable hash", *A)

    def check_strength(self, path, i, user, d):
        A = (path, i, user)
        sch, rating, p = d["scheme"], d["rating"], d["params"]
        if rating == "broken":
            self.add("high", "broken-scheme", "%s is broken or unsalted and trivially guessable offline" % sch, *A)
        elif rating == "weak":
            self.add("medium", "weak-scheme", "%s is a legacy scheme; migrate to yescrypt, bcrypt or argon2id" % sch, *A)
        if sch.startswith("bcrypt") and "cost" in p and p["cost"] < self.o.min_bcrypt_cost:
            self.add("medium", "low-bcrypt-cost", "bcrypt cost %d is below %d" % (p["cost"], self.o.min_bcrypt_cost), *A)
        if sch in ("sha256-crypt", "sha512-crypt") and p.get("rounds") is not None and p["rounds"] < self.o.min_rounds:
            self.add("medium", "low-rounds", "%s rounds=%d is below %d" % (sch, p["rounds"], self.o.min_rounds), *A)
        if sch.startswith("argon2") and "memory_kib" in p:
            if p["memory_kib"] < 19456 or p["time_cost"] < 2:
                self.add("low", "weak-params", "argon2 m=%d KiB t=%d is under the commonly advised minimum (m>=19456, t>=2)" % (p["memory_kib"], p["time_cost"]), *A)
            if p["variant"] != "id":
                self.add("info", "argon2-variant", "argon2%s used; argon2id is the usual recommendation" % p["variant"], *A)

    def check_age(self, path, i, user, f):
        A = (path, i, user)
        today = int(self.o.now // 86400)
        lastchg = f[2].strip() if len(f) > 2 else ""
        maxd = f[4].strip() if len(f) > 4 else ""
        expire = f[7].strip() if len(f) > 7 else ""
        lc = None
        if lastchg != "":
            if re.fullmatch(r"-?\d{1,9}", lastchg):
                lc = int(lastchg)
            else:
                self.add("low", "bad-age-field", "last-change field is not a number", *A)
        if lc is not None:
            if lc > today:
                self.add("medium", "lastchg-future", "last password change is %d days in the future (clock skew or tampering)" % (lc - today), *A)
            elif lc == 0:
                self.add("info", "must-change", "password must be changed at next login (lastchg=0)", *A)
            elif today - lc > self.o.max_age_days:
                self.add("low", "password-old", "password last changed %d days ago (limit %d)" % (today - lc, self.o.max_age_days), *A)
        md = None
        if maxd != "":
            if re.fullmatch(r"-?\d{1,9}", maxd):
                md = int(maxd)
            else:
                self.add("low", "bad-age-field", "max-age field is not a number", *A)
        if md is None or md >= 99999 or md < 0:
            self.add("low", "never-expires", "password never expires (max-age %s)" % ("unset" if md is None else str(md)), *A)
        if expire != "" and re.fullmatch(r"\d{1,9}", expire) and int(expire) < today:
            self.add("info", "account-expired", "account expiry date is in the past", *A)

    def finish_duplicates(self):
        for h, members in self.groups.items():
            uniq = {}
            for path, i, user, salted, scheme, locked in members:
                uniq.setdefault((path, user), (path, i, user, salted, scheme, locked))
            if len(uniq) < 2:
                continue
            users = [m[2] for m in uniq.values()]
            first = list(uniq.values())[0]
            shown = ", ".join(esc(u) for u in users[:10]) + (" (+%d more)" % (len(users) - 10) if len(users) > 10 else "")
            note = "unsalted scheme: identical hash means identical password" if not first[3] else \
                "identical salted hash: same password reused or hash copied"
            self.add("medium", "duplicate-hash", "%d accounts share hash fp:%s (%s): %s" % (len(users), self.fp(h), note, shown),
                     first[0], first[1], first[2])


def sanitize_fail(sev):
    return SEV_ORDER[sev]


def summarize(aud):
    counts = {k: 0 for k in SEV_ORDER}
    for f in aud.findings:
        counts[f["severity"]] += 1
    schemes = {}
    for a in aud.accounts:
        schemes[a["scheme"]] = schemes.get(a["scheme"], 0) + 1
    return {"counts": counts, "total_findings": len(aud.findings), "accounts": len(aud.accounts), "schemes": schemes}


def render_text(aud, report, show_accounts):
    out = ["pwhash-audit %s (hashes are never printed; fp is a per-run keyed fingerprint)" % __version__]
    for fe in aud.files:
        if fe["error"]:
            out.append("FILE %s: ERROR %s" % (fe["path"], fe["error"]))
        else:
            out.append("FILE %s (%s, %d accounts)" % (fe["path"], fe["format"], fe["accounts"]))
    if show_accounts and aud.accounts:
        out.append("")
        out.append("  %-18s %-18s %-14s %s" % ("user", "scheme", "mask", "fp"))
        for a in aud.accounts:
            out.append("  %-18s %-18s %-14s %s" % (a["user"][:18], a["scheme"], a["mask"], a["fp"]))
    out.append("")
    fl = sorted(aud.findings, key=lambda f: (-SEV_ORDER[f["severity"]], f["file"] or "", f["line"] or 0))
    for f in fl:
        where = ""
        if f["file"]:
            where += " [%s]" % os.path.basename(f["file"])
        if f["line"]:
            where += " line %d" % f["line"]
        if f["user"]:
            where += " user '%s'" % f["user"]
        out.append("%-8s %-22s%s: %s" % (f["severity"].upper(), f["code"], where, f["message"]))
    s = report["summary"]
    out.append("")
    out.append("Summary: %d findings (%s) across %d accounts" % (
        s["total_findings"], ", ".join("%d %s" % (s["counts"][k], k) for k in ("critical", "high", "medium", "low", "info") if s["counts"][k]) or "none",
        s["accounts"]))
    return "\n".join(out)


def atomic_write(path, text):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".pwhash-audit-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def build_parser():
    p = argparse.ArgumentParser(prog="pwhash-audit", description="Audit password-hash files (shadow, htpasswd, user:hash) without cracking anything.")
    p.add_argument("files", nargs="*", help="files to audit ('-' reads stdin)")
    p.add_argument("--format", choices=["auto", "shadow", "htpasswd", "generic"], default="auto")
    p.add_argument("--passwd", metavar="FILE", help="optional /etc/passwd to identify service accounts and uid 0")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--list", action="store_true", help="also list every account with scheme and masked fingerprint")
    p.add_argument("--fail-on", choices=list(SEV_ORDER), default="low", help="lowest severity that yields exit 1 (default low)")
    p.add_argument("--min-bcrypt-cost", type=int, default=10)
    p.add_argument("--min-rounds", type=int, default=5000, help="minimum explicit rounds= for sha256/512-crypt")
    p.add_argument("--max-age-days", type=int, default=730)
    p.add_argument("--uid-min", type=int, default=1000, help="uids below this (not 0) count as service accounts with --passwd")
    p.add_argument("--now", type=float, default=None, help="override current time (epoch seconds), for reproducible output")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    p.add_argument("--no-stat", action="store_true", help="skip file permission and ownership checks")
    p.add_argument("--output", metavar="FILE", help="write the report to FILE atomically instead of stdout")
    p.add_argument("--version", action="version", version="pwhash-audit " + __version__)
    return p


def main(argv=None):
    p = build_parser()
    try:
        o = p.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    if not o.files:
        sys.stderr.write("pwhash-audit: no files given\n")
        return 2
    if o.max_bytes < 1 or o.min_bcrypt_cost < 0 or o.min_rounds < 0 or o.max_age_days < 0:
        sys.stderr.write("pwhash-audit: numeric options must be positive\n")
        return 2
    if o.now is None:
        o.now = time.time()
    aud = Auditor(o)
    if o.passwd:
        try:
            aud.passwd = parse_passwd(o.passwd, o.max_bytes)
        except InputError as e:
            sys.stderr.write("pwhash-audit: --passwd: %s\n" % e)
            return 2
    for path in o.files:
        aud.audit_file(path)
    aud.finish_duplicates()
    errors = [{"file": fe["path"], "error": fe["error"]} for fe in aud.files if fe["error"]]
    report = {
        "tool": "pwhash-audit", "version": __version__, "files": aud.files, "accounts": aud.accounts,
        "findings": sorted(aud.findings, key=lambda f: (-SEV_ORDER[f["severity"]], f["file"] or "", f["line"] or 0)),
        "errors": errors, "summary": summarize(aud),
    }
    text = json.dumps(report, indent=2, sort_keys=False) if o.json else render_text(aud, report, o.list)
    try:
        if o.output:
            atomic_write(o.output, text + "\n")
        else:
            sys.stdout.write(text + "\n")
    except OSError as e:
        sys.stderr.write("pwhash-audit: cannot write output: %s\n" % (e.strerror or "error"))
        return 2
    if errors:
        for e in errors:
            sys.stderr.write("pwhash-audit: %s: %s\n" % (e["file"], e["error"]))
        return 2
    thr = SEV_ORDER[o.fail_on]
    return 1 if any(SEV_ORDER[f["severity"]] >= thr for f in aud.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
