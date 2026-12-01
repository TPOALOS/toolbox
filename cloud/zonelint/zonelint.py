#!/usr/bin/env python3
"""zonelint: offline lint of DNS zone files in BIND master-file format.

Parses text only. Never performs a DNS lookup, never opens a socket, never
follows $INCLUDE. Exit codes: 0 clean, 1 findings, 2 usage or input error.
"""
import argparse
import ipaddress
import json
import os
import re
import stat
import sys

__version__ = "1.0.0"

MAX_BYTES_DEFAULT = 5 * 1024 * 1024
MAX_RECORDS = 200000
SEVERITIES = ("info", "low", "medium", "high")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

CLASSES = {"IN", "CH", "HS", "CS"}
KNOWN_TYPES = {
    "A", "AAAA", "AFSDB", "APL", "CAA", "CDNSKEY", "CDS", "CERT", "CNAME", "CSYNC", "DHCID", "DLV",
    "DNAME", "DNSKEY", "DS", "EUI48", "EUI64", "HINFO", "HIP", "HTTPS", "IPSECKEY", "KEY", "KX",
    "LOC", "MX", "NAPTR", "NS", "NSEC", "NSEC3", "NSEC3PARAM", "OPENPGPKEY", "PTR", "RP", "RRSIG",
    "SIG", "SMIMEA", "SOA", "SPF", "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI", "ZONEMD",
}
ANY_TYPES = {"ANY", "*", "AXFR", "IXFR", "MAILA", "MAILB"}
DNSSEC_COEXIST = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM"}
NAME_TARGET_TYPES = {"NS", "CNAME", "MX", "PTR", "DNAME", "SRV"}

TAKEOVER_SUFFIXES = (
    "herokuapp.com", "herokudns.com", "github.io", "githubusercontent.com", "azurewebsites.net",
    "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net",
    "azureedge.net", "azurefd.net", "azure-api.net", "elasticbeanstalk.com", "cloudfront.net",
    "fastly.net", "netlify.app", "netlify.com", "surge.sh", "bitbucket.io", "zendesk.com",
    "readme.io", "ghost.io", "statuspage.io", "wordpress.com", "myshopify.com",
    "unbouncepages.com", "helpscoutdocs.com", "cargocollective.com", "pantheonsite.io",
    "wpengine.com", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "appspot.com",
)
COMMON_TLDS = {
    "com", "net", "org", "io", "info", "biz", "edu", "gov", "dev", "app", "co", "uk", "de", "fr",
    "nl", "ru", "cn", "jp", "br", "au", "ca", "eu", "us", "xyz", "online", "site", "test",
}


def clean(value, limit=200):
    s = value if isinstance(value, str) else repr(value)
    s = _CTRL.sub(lambda m: "\\x%02x" % ord(m.group(0)), s)
    return s if len(s) <= limit else s[:limit] + "..."


class InputError(Exception):
    pass


def read_capped(path, max_bytes):
    if path == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise InputError("stdin larger than %d bytes" % max_bytes)
        return data
    try:
        st = os.lstat(path)
    except OSError as e:
        raise InputError("cannot read %s: %s" % (clean(path), e.strerror or e))
    if stat.S_ISLNK(st.st_mode):
        raise InputError("%s is a symlink; refusing to follow it" % clean(path))
    if not stat.S_ISREG(st.st_mode):
        raise InputError("%s is not a regular file" % clean(path))
    if st.st_size > max_bytes:
        raise InputError("%s is larger than %d bytes" % (clean(path), max_bytes))
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as e:
        raise InputError("cannot read %s: %s" % (clean(path), e.strerror or e))
    if len(data) > max_bytes:
        raise InputError("%s is larger than %d bytes" % (clean(path), max_bytes))
    return data


def decode(data):
    if b"\x00" in data[:8192]:
        raise InputError("input looks binary (NUL bytes), not a zone file")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("input is not valid UTF-8")


# ---------------------------------------------------------------- tokenizer

class Logical(object):
    __slots__ = ("lineno", "ws", "tokens")

    def __init__(self, lineno, ws):
        self.lineno = lineno
        self.ws = ws
        self.tokens = []  # (text, quoted)


def tokenize(text, problems):
    """Split zone text into logical lines (parentheses joined, comments dropped).

    problems: list of (lineno, message) appended for syntax trouble.
    """
    logical = []
    cur = None
    depth = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if cur is None:
            cur = Logical(lineno, line[:1] in (" ", "\t"))
        i, n = 0, len(line)
        while i < n:
            c = line[i]
            if c in " \t":
                i += 1
            elif c == ";":
                break
            elif c == "(":
                depth += 1
                i += 1
            elif c == ")":
                if depth == 0:
                    problems.append((lineno, "unbalanced ')'"))
                else:
                    depth -= 1
                i += 1
            elif c == '"':
                i += 1
                buf = []
                closed = False
                while i < n:
                    ch = line[i]
                    if ch == "\\" and i + 1 < n:
                        buf.append(ch + line[i + 1])
                        i += 2
                        continue
                    if ch == '"':
                        closed = True
                        i += 1
                        break
                    buf.append(ch)
                    i += 1
                if not closed:
                    problems.append((lineno, "unterminated quoted string"))
                cur.tokens.append(("".join(buf), True))
            else:
                j = i
                while j < n and line[j] not in " \t;()\"":
                    if line[j] == "\\" and j + 1 < n:
                        j += 1
                    j += 1
                cur.tokens.append((line[i:j], False))
                i = j
        if depth == 0:
            if cur.tokens:
                logical.append(cur)
            cur = None
    if cur is not None:
        problems.append((cur.lineno, "unbalanced '(' at end of file"))
        if cur.tokens:
            logical.append(cur)
    return logical


_TTL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_ttl(tok):
    if re.fullmatch(r"\d+", tok):
        v = int(tok)
        return v if v <= 2 ** 40 else None
    if re.fullmatch(r"(?:\d+[smhdwSMHDW])+", tok):
        total = 0
        for num, unit in re.findall(r"(\d+)([smhdwSMHDW])", tok):
            total += int(num) * _TTL_UNITS[unit.lower()]
        return total
    return None


def absolutize(name, origin):
    """Return (fqdn_lowercase_with_trailing_dot, was_relative)."""
    if name == "@":
        return (origin or "@"), False
    if name.endswith("."):
        return name.lower(), False
    if origin:
        return (name + "." + origin).lower(), True
    return (name + ".").lower(), True


class Record(object):
    __slots__ = ("line", "owner", "owner_raw", "ttl", "ttl_explicit", "cls", "rtype", "rdata", "quoted", "origin")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


def parse_zone(text, origin=None):
    problems = []
    logical = tokenize(text, problems)
    records = []
    notes = []  # (lineno, text) for $INCLUDE/$GENERATE
    default_ttl = None
    last_ttl = None
    last_owner = None
    cur_origin = origin if origin and origin.endswith(".") else (origin + "." if origin else None)
    for lg in logical:
        toks = lg.tokens
        first, fq = toks[0]
        if not lg.ws and not fq and first.startswith("$"):
            d = first.upper()
            arg = toks[1][0] if len(toks) > 1 else None
            if d == "$ORIGIN":
                if arg is None:
                    problems.append((lg.lineno, "$ORIGIN without a name"))
                else:
                    cur_origin = absolutize(arg, cur_origin)[0]
            elif d == "$TTL":
                v = parse_ttl(arg) if arg else None
                if v is None:
                    problems.append((lg.lineno, "$TTL with invalid value %s" % clean(arg or "", 40)))
                else:
                    default_ttl = v
            elif d in ("$INCLUDE", "$GENERATE"):
                notes.append((lg.lineno, "%s not processed (offline, single file); records it provides are not linted" % d))
            else:
                problems.append((lg.lineno, "unknown directive %s" % clean(first, 40)))
            continue
        idx = 0
        if lg.ws:
            if last_owner is None:
                problems.append((lg.lineno, "record with no owner name and no previous owner"))
                continue
            owner_raw = last_owner
        else:
            owner_raw = first
            idx = 1
            last_owner = owner_raw
        ttl = None
        cls = None
        for _ in range(2):
            if idx < len(toks) and not toks[idx][1]:
                t = toks[idx][0]
                if cls is None and t.upper() in CLASSES:
                    cls = t.upper()
                    idx += 1
                    continue
                if ttl is None:
                    v = parse_ttl(t)
                    if v is not None:
                        ttl = v
                        idx += 1
                        continue
            break
        if idx >= len(toks):
            problems.append((lg.lineno, "record has no type"))
            continue
        rtype = toks[idx][0].upper()
        rdata = [t for t, _q in toks[idx + 1:]]
        quoted = [q for _t, q in toks[idx + 1:]]
        explicit = ttl is not None
        eff = ttl if explicit else (default_ttl if default_ttl is not None else last_ttl)
        if explicit and default_ttl is None:
            last_ttl = ttl
        if len(records) >= MAX_RECORDS:
            problems.append((lg.lineno, "record limit (%d) reached; rest of file ignored" % MAX_RECORDS))
            break
        owner, _rel = absolutize(owner_raw, cur_origin)
        records.append(Record(line=lg.lineno, owner=owner, owner_raw=owner_raw, ttl=eff, ttl_explicit=explicit,
                              cls=cls or "IN", rtype=rtype, rdata=rdata, quoted=quoted, origin=cur_origin))
    return records, problems, notes


# ---------------------------------------------------------------- lint

def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


_V4_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def private_reason(addr):
    if addr.version == 4:
        if addr.is_loopback:
            return "loopback"
        if addr.is_link_local:
            return "link-local"
        if addr in ipaddress.ip_network("100.64.0.0/10"):
            return "carrier-grade NAT (100.64.0.0/10)"
        for net in _V4_PRIVATE:
            if addr in net:
                return "private (RFC1918)"
        if addr.is_unspecified:
            return "unspecified"
        return None
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr in ipaddress.ip_network("fc00::/7"):
        return "unique-local (fc00::/7)"
    if addr.is_unspecified:
        return "unspecified"
    return None


class Lint(object):
    def __init__(self, records, problems, notes, origin, opts):
        self.records = records
        self.problems = problems
        self.notes = notes
        self.origin = origin
        self.opts = opts
        self.findings = []
        self._seen = set()

    def add(self, rule, name, severity, line, message):
        key = (rule, line, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({"rule": rule, "name": name, "severity": severity, "line": line,
                              "message": clean(message, 400)})

    def target(self, rec, raw):
        return absolutize(raw, rec.origin)

    def run(self):
        recs = self.records
        for ln, msg in self.problems:
            self.add("ZL900", "syntax", "medium", ln, msg)
        for ln, msg in self.notes:
            self.add("ZL901", "not-processed", "info", ln, msg)
        soas = [r for r in recs if r.rtype == "SOA"]
        apex = soas[0].owner if soas else self.origin
        if apex == "@":
            apex = None
        by_owner = {}
        for r in recs:
            by_owner.setdefault(r.owner, []).append(r)
        cname_owners = {r.owner for r in recs if r.rtype == "CNAME"}

        # SOA
        if not soas:
            self.add("ZL100", "missing-soa", "high", 0, "no SOA record; a zone needs exactly one")
        elif len(soas) > 1:
            for r in soas[1:]:
                self.add("ZL101", "multiple-soa", "high", r.line, "more than one SOA record (first at line %d)" % soas[0].line)
        for r in soas:
            self.check_soa(r)

        # NS
        if apex:
            ns = [r for r in by_owner.get(apex, []) if r.rtype == "NS"]
            if not ns:
                self.add("ZL110", "missing-ns", "high", 0, "no NS records at the apex (%s)" % clean(apex, 100))
            elif len(ns) < 2:
                self.add("ZL111", "single-ns", "medium", ns[0].line, "only one NS at the apex; RFC 2182 asks for at least two on separate networks")
            for r in recs:
                if not (r.owner == apex or r.owner.endswith("." + apex)) and r.rtype != "SOA":
                    self.add("ZL240", "out-of-zone", "medium", r.line,
                             "owner %s is outside the zone %s" % (clean(r.owner, 100), clean(apex, 100)))
        else:
            self.add("ZL001", "unknown-origin", "medium", 0,
                     "no $ORIGIN, no --origin and no SOA owner: relative names cannot be resolved")

        # per-owner CNAME rules
        for owner, group in by_owner.items():
            cn = [r for r in group if r.rtype == "CNAME"]
            if not cn:
                continue
            if len(cn) > 1:
                self.add("ZL122", "multiple-cname", "high", cn[1].line, "%s has more than one CNAME" % clean(owner, 100))
            if apex and owner == apex:
                self.add("ZL120", "cname-at-apex", "high", cn[0].line, "CNAME at the zone apex conflicts with SOA/NS (use ALIAS/ANAME at your provider or an A record)")
            others = [r for r in group if r.rtype != "CNAME" and r.rtype not in DNSSEC_COEXIST]
            if others and not (apex and owner == apex):
                types = sorted({r.rtype for r in others})
                self.add("ZL121", "cname-coexists", "high", cn[0].line,
                         "%s has a CNAME and also %s records; a CNAME must be the only record at its name"
                         % (clean(owner, 100), ", ".join(types)))

        for r in recs:
            self.check_record(r, cname_owners, apex)
        self.check_mail_policy(recs, by_owner, apex)
        if apex and not any(r.rtype == "CAA" for r in by_owner.get(apex, [])):
            self.add("ZL220", "missing-caa", "info", 0, "no CAA record at the apex; any CA may issue certificates for this domain")

        order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["line"], f["rule"]))
        return self.findings

    def check_soa(self, r):
        d = r.rdata
        if len(d) != 7:
            self.add("ZL102", "bad-soa", "medium", r.line, "SOA should have 7 fields (mname rname serial refresh retry expire minimum), found %d" % len(d))
            return
        if "@" in d[1]:
            self.add("ZL103", "soa-rname-at", "medium", r.line, "SOA RNAME uses '@'; write the mailbox with a dot instead (hostmaster.example.com.)")
        serial = d[2]
        if not re.fullmatch(r"\d+", serial) or int(serial) > 4294967295:
            self.add("ZL104", "bad-serial", "medium", r.line, "SOA serial %s is not a 32-bit unsigned integer" % clean(serial, 40))
        elif int(serial) == 0:
            self.add("ZL104", "bad-serial", "medium", r.line, "SOA serial is 0")
        elif not self.serial_looks_dated(serial):
            self.add("ZL105", "serial-format", "info", r.line,
                     "serial %s is not in YYYYMMDDnn form (fine if you use a counter or epoch, but dated serials are easier to audit)" % serial)
        nums = [parse_ttl(x) for x in d[3:7]]
        if any(n is None for n in nums):
            self.add("ZL102", "bad-soa", "medium", r.line, "SOA timer fields must be numbers or TTL units")
        else:
            refresh, retry, expire, minimum = nums
            if expire < refresh + retry:
                self.add("ZL106", "soa-timers", "low", r.line, "SOA expire (%d) is shorter than refresh+retry (%d)" % (expire, refresh + retry))

    @staticmethod
    def serial_looks_dated(serial):
        if len(serial) != 10:
            return False
        y, m, d = int(serial[:4]), int(serial[4:6]), int(serial[6:8])
        return 1990 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31

    def check_record(self, r, cname_owners, apex):
        t = r.rtype
        o = self.opts
        if t in ANY_TYPES:
            self.add("ZL190", "any-type", "medium", r.line, "record type %s is a query type and cannot appear in a zone file" % clean(t, 20))
            return
        if t not in KNOWN_TYPES and not re.fullmatch(r"TYPE\d+", t):
            self.add("ZL191", "unknown-type", "low", r.line, "unrecognized record type %s" % clean(t, 30))
        if r.cls != "IN":
            self.add("ZL192", "non-in-class", "info", r.line, "class %s record in what looks like an internet zone" % r.cls)
        if r.owner.startswith("*."):
            self.add("ZL150", "wildcard", "info", r.line, "wildcard record %s answers for every undefined name below it" % clean(r.owner, 100))
        if r.ttl is not None:
            if r.ttl < o["min_ttl"]:
                self.add("ZL160", "low-ttl", "low", r.line, "TTL %d is very low (< %d); heavy query load and slow caching" % (r.ttl, o["min_ttl"]))
            elif r.ttl > o["max_ttl"]:
                self.add("ZL161", "high-ttl", "low", r.line, "TTL %d is very high (> %d); changes will take a long time to propagate" % (r.ttl, o["max_ttl"]))
        elif t != "SOA":
            self.add("ZL162", "no-ttl", "info", r.line, "no TTL and no $TTL in effect; the server default applies")

        if t in ("A", "AAAA"):
            self.check_address(r)
        if t in NAME_TARGET_TYPES:
            raw = None
            if t == "MX" and len(r.rdata) == 2:
                raw = r.rdata[1]
            elif t == "SRV" and len(r.rdata) == 4:
                raw = r.rdata[3]
            elif t in ("NS", "CNAME", "PTR", "DNAME") and len(r.rdata) == 1:
                raw = r.rdata[0]
            elif t in ("MX", "SRV", "NS", "CNAME", "PTR", "DNAME"):
                self.add("ZL102", "bad-rdata", "medium", r.line, "%s record has the wrong number of fields" % t)
            if raw is not None and raw != ".":
                self.check_target(r, raw, cname_owners)
        if t == "CNAME" and len(r.rdata) == 1:
            tgt, _ = self.target(r, r.rdata[0])
            for suf in TAKEOVER_SUFFIXES:
                if tgt.rstrip(".") == suf or tgt.rstrip(".").endswith("." + suf) or ".s3-website" in tgt:
                    self.add("ZL180", "takeover-prone-cname", "info", r.line,
                             "CNAME to %s: provider hostnames can be claimed by others when the resource is deleted; verify the target still exists" % clean(tgt, 100))
                    break
        if t == "TXT":
            for txt, q in zip(r.rdata, r.quoted):
                if len(txt) > 255:
                    self.add("ZL250", "txt-too-long", "medium", r.line, "TXT string is %d bytes; a single string is limited to 255 (split it into several quoted strings)" % len(txt))
        if r.owner_raw != "@" and not r.owner_raw.endswith(".") and apex and self.looks_absolute(r.owner_raw, r.origin):
            self.add("ZL200", "missing-trailing-dot", "medium", r.line,
                     "owner %s has no trailing dot and already contains the zone name; it expands to %s"
                     % (clean(r.owner_raw, 100), clean(r.owner, 120)))

    def looks_absolute(self, raw, origin):
        low = raw.lower()
        if origin:
            o = origin.rstrip(".").lower()
            if low == o or low.endswith("." + o):
                return True
        labels = low.split(".")
        return len(labels) >= 3 and labels[-1] in COMMON_TLDS and not raw.startswith("*")

    def check_address(self, r):
        if len(r.rdata) != 1:
            self.add("ZL211", "bad-address", "medium", r.line, "%s record must have exactly one address" % r.rtype)
            return
        try:
            addr = ipaddress.ip_address(r.rdata[0])
        except ValueError:
            self.add("ZL211", "bad-address", "medium", r.line, "%s record has an invalid address %s" % (r.rtype, clean(r.rdata[0], 60)))
            return
        if (r.rtype == "A") != (addr.version == 4):
            self.add("ZL211", "bad-address", "medium", r.line, "%s record holds an IPv%d address" % (r.rtype, addr.version))
            return
        if not self.opts["allow_private"]:
            why = private_reason(addr)
            if why:
                self.add("ZL210", "private-address", "medium", r.line,
                         "%s record points at a %s address (%s); not reachable from the public internet" % (r.rtype, why, addr))

    def check_target(self, r, raw, cname_owners):
        t = r.rtype
        if is_ip(raw):
            if t in ("MX", "NS"):
                self.add("ZL130" if t == "MX" else "ZL140", "target-is-ip", "high", r.line,
                         "%s target %s is an IP address; it must be a host name" % (t, raw))
            return
        tgt, rel = self.target(r, raw)
        if t in ("MX", "NS") and tgt in cname_owners:
            self.add("ZL130" if t == "MX" else "ZL140", "target-is-cname", "medium" if t == "MX" else "high", r.line,
                     "%s target %s is a CNAME in this zone; %s must point at an address-bearing host"
                     % (t, clean(tgt, 100), t))
        if rel and not raw.endswith(".") and self.looks_absolute(raw, r.origin):
            self.add("ZL200", "missing-trailing-dot", "medium", r.line,
                     "%s target %s has no trailing dot and looks fully qualified; it expands to %s"
                     % (t, clean(raw, 100), clean(tgt, 120)))

    def check_mail_policy(self, recs, by_owner, apex):
        if not apex:
            return
        spf = [r for r in by_owner.get(apex, []) if r.rtype == "TXT" and "".join(r.rdata).lower().startswith("v=spf1")]
        has_mail_hint = any(r.rtype == "MX" for r in by_owner.get(apex, []))
        if not spf:
            self.add("ZL170", "missing-spf", "low" if has_mail_hint else "info", 0,
                     "no SPF TXT record (v=spf1 ...) at the apex; publish one (\"v=spf1 -all\" if the domain sends no mail)")
        elif len(spf) > 1:
            self.add("ZL171", "multiple-spf", "high", spf[1].line, "more than one SPF record at the apex; receivers return permerror, so SPF fails")
        for r in spf:
            val = "".join(r.rdata).lower()
            if re.search(r"(^|\s)\+all(\s|$)", val):
                self.add("ZL172", "spf-plus-all", "high", r.line, "SPF ends in +all, which authorizes every sender on the internet")
        dm_owner = "_dmarc." + apex
        dmarc = [r for r in by_owner.get(dm_owner, []) if r.rtype == "TXT" and "".join(r.rdata).lower().startswith("v=dmarc1")]
        if not dmarc:
            self.add("ZL173", "missing-dmarc", "low" if has_mail_hint else "info", 0, "no DMARC TXT record at _dmarc.%s" % clean(apex, 100))
        elif len(dmarc) > 1:
            self.add("ZL174", "multiple-dmarc", "medium", dmarc[1].line, "more than one DMARC record; receivers ignore the policy")


def lint_text(text, origin=None, allow_private=False, min_ttl=60, max_ttl=604800):
    records, problems, notes = parse_zone(text, origin)
    apex = None
    soa = [r for r in records if r.rtype == "SOA"]
    if soa:
        apex = soa[0].owner if soa[0].owner != "@" else None
    if apex is None and origin:
        apex = origin if origin.endswith(".") else origin + "."
        apex = apex.lower()
    if apex is None:
        for r in records:
            if r.origin:
                apex = r.origin.lower()
                break
    lt = Lint(records, problems, notes, apex, {"allow_private": allow_private, "min_ttl": min_ttl, "max_ttl": max_ttl})
    return len(records), apex, lt.run()


# ---------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(
        prog="zonelint",
        description="Offline lint of DNS zone files (BIND master format). Never does DNS lookups.",
        epilog="Exit codes: 0 clean, 1 findings, 2 usage or input error.")
    p.add_argument("files", nargs="+", help="zone files ('-' for stdin)")
    p.add_argument("--origin", help="default origin when the file has no $ORIGIN (for example example.com.)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low",
                   help="lowest severity that makes the exit code 1 (default: low, so info alone is clean)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    p.add_argument("--allow-private", action="store_true", help="do not flag private/RFC1918 addresses (internal zones)")
    p.add_argument("--min-ttl", type=int, default=60, help="TTLs below this are flagged (default 60)")
    p.add_argument("--max-ttl", type=int, default=604800, help="TTLs above this are flagged (default 604800)")
    p.add_argument("--max-bytes", type=int, default=MAX_BYTES_DEFAULT, help="refuse files larger than this")
    p.add_argument("--version", action="version", version="zonelint " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.max_bytes < 1 or args.min_ttl < 0 or args.max_ttl < 1:
        print("zonelint: --max-bytes, --min-ttl and --max-ttl must be sensible positive numbers", file=sys.stderr)
        return 2
    if args.origin is not None and (not args.origin.strip() or _CTRL.search(args.origin) or len(args.origin) > 255):
        print("zonelint: invalid --origin", file=sys.stderr)
        return 2
    results, errors, fail = [], 0, False
    for f in args.files:
        entry = {"file": clean(f, 300)}
        try:
            text = decode(read_capped(f, args.max_bytes))
        except InputError as e:
            entry["error"] = str(e)
            errors += 1
            results.append(entry)
            continue
        n, apex, findings = lint_text(text, args.origin, args.allow_private, args.min_ttl, args.max_ttl)
        findings = [x for x in findings if RANK[x["severity"]] >= RANK[args.min_severity]]
        counts = {s: 0 for s in SEVERITIES}
        for x in findings:
            counts[x["severity"]] += 1
            if RANK[x["severity"]] >= RANK[args.fail_on]:
                fail = True
        entry.update({"zone": clean(apex or "", 255), "records": n, "findings": findings, "summary": counts})
        results.append(entry)
    if args.json:
        print(json.dumps({"tool": "zonelint", "version": __version__, "results": results}, indent=2))
    else:
        for r in results:
            if "error" in r:
                print("%s: ERROR %s" % (r["file"], r["error"]), file=sys.stderr)
                continue
            print("%s (zone %s, %d records)" % (r["file"], r["zone"] or "unknown", r["records"]))
            if not r["findings"]:
                print("  no findings")
            for x in r["findings"]:
                loc = "line %d" % x["line"] if x["line"] else "zone"
                print("  %-6s %s %-8s %s" % (x["severity"].upper(), x["rule"], loc, x["message"]))
            s = r["summary"]
            print("  summary: %d high, %d medium, %d low, %d info" % (s["high"], s["medium"], s["low"], s["info"]))
    if errors:
        return 2
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
