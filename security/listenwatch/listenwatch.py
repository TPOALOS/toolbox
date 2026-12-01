#!/usr/bin/env python3
"""listenwatch - what is listening on this machine, and who can reach it?

Lists the TCP/UDP ports your machine is listening on (using `ss` on Linux or `lsof` on macOS), says
whether each one is reachable only from this machine or from the network, and flags the risky ones
(a database, Redis, Docker API ... open to every interface). Save a baseline once and get told when a
NEW listener appears. Read-only: it only runs the two standard listing commands, never scans anything.
Standard library only. Exit codes: 0 = nothing unexpected, 1 = unexpected network-reachable listeners,
2 = could not list sockets / usage error.
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys

__version__ = "1.0.0"

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp",
    139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 631: "cups",
    873: "rsync", 993: "imaps", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker-api", 2376: "docker-tls",
    3000: "dev-server", 3306: "mysql", 3389: "rdp", 5000: "dev-server", 5353: "mdns", 5432: "postgres", 5900: "vnc",
    5984: "couchdb", 6379: "redis", 8000: "dev-server", 8080: "http-alt", 8443: "https-alt", 8888: "jupyter",
    9000: "dev-server", 9200: "elasticsearch", 9300: "elasticsearch-cluster", 11211: "memcached", 27017: "mongodb",
}
# Services that must not face the network without authentication and TLS: exposure is HIGH severity.
RISKY = {23, 111, 139, 445, 873, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 5984, 6379, 8888, 9200, 9300,
         11211, 27017}
COMMAND_TIMEOUT = 10


def split_hostport(text):
    """'127.0.0.1:22', '[::1]:631', '*:80', 'fe80::1%lo0.123' -> (host, port) or None."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
    elif "." in text and text.rsplit(".", 1)[-1].isdigit() and ":" in text:  # BSD style fe80::1%lo0.123
        host, _, port = text.rpartition(".")
    else:
        host, _, port = text.rpartition(":")
    host = host.split("%", 1)[0]
    if not port.isdigit():
        return None
    return host, int(port)


def classify_scope(host):
    """'local' (this machine only), 'all' (every interface) or 'specific' (one non-loopback address)."""
    if host in ("*", "", "0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
        return "all"
    if host == "localhost":
        return "local"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return "specific"
    if addr.is_loopback:
        return "local"
    if addr.is_unspecified:
        return "all"
    return "specific"


def parse_ss(text):
    """Records from `ss -H -tuln -p` output."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        netid, state = parts[0].lower(), parts[1].upper()
        if netid not in ("tcp", "udp") or state not in ("LISTEN", "UNCONN"):
            continue
        if netid == "tcp" and state != "LISTEN":
            continue
        hp = split_hostport(parts[4])
        if hp is None:
            continue
        proc = re.search(r'\("([^"]+)",pid=(\d+)', line)
        out.append(make_record(netid, hp[0], hp[1], proc.group(1) if proc else None, int(proc.group(2)) if proc else None))
    return out


LSOF_LINE = re.compile(r"^(\S+)\s+(\d+)\s+(\S+)\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+(TCP|UDP)\s+(\S+)")


def parse_lsof(text):
    """Records from `lsof -nP -iTCP -sTCP:LISTEN` / `-iUDP` output."""
    out = []
    for line in text.splitlines():
        m = LSOF_LINE.match(line)
        if not m:
            continue
        command, pid, _user, proto, name = m.groups()
        if "->" in name:  # a connected socket (an established flow), not a listener
            continue
        hp = split_hostport(name)
        if hp is None:
            continue
        out.append(make_record(proto.lower(), hp[0], hp[1], command.replace("\\x20", " "), int(pid)))
    return out


def make_record(proto, host, port, process, pid):
    scope = classify_scope(host)
    return {"proto": proto, "address": host or "*", "port": port, "scope": scope,
            "service": SERVICES.get(port), "process": process, "pid": pid}


def dedupe(records):
    """One record per (proto, address, port); keeps the first process seen."""
    seen, out = set(), []
    for r in records:
        key = (r["proto"], r["address"], r["port"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return sorted(out, key=lambda r: (r["port"], r["proto"], r["address"]))


def run_command(argv):
    return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=COMMAND_TIMEOUT,
                          env=dict(os.environ, LC_ALL="C"))


def collect(runner=run_command, which=shutil.which):
    """List listening sockets with `ss` (Linux) or `lsof` (macOS and others). Raises RuntimeError if neither works."""
    if which("ss"):
        res = runner(["ss", "-H", "-tuln", "-p"])
        if res.returncode == 0:
            return dedupe(parse_ss(res.stdout)), "ss"
    if which("lsof"):
        records = []
        for argv in (["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], ["lsof", "-nP", "-iUDP"]):
            res = runner(argv)
            if res.returncode in (0, 1):  # lsof exits 1 when nothing matches
                records += parse_lsof(res.stdout)
        return dedupe(records), "lsof"
    raise RuntimeError("neither `ss` nor `lsof` is available on this machine")


def key_of(r):
    return "%s/%d/%s" % (r["proto"], r["port"], r["scope"])


def assess(records, allow_ports=(), baseline=None):
    """Annotate each record with severity/reason. Network-reachable listeners are findings unless allowed or in the baseline."""
    allowed = set(allow_ports)
    known = set(baseline) if baseline is not None else None
    for r in records:
        r["severity"], r["reason"] = "OK", "only reachable from this machine"
        if r["scope"] == "local":
            continue
        where = "every network interface" if r["scope"] == "all" else "the address %s" % r["address"]
        if r["port"] in allowed:
            r["reason"] = "reachable on %s, port is on your allow list" % where
        elif known is not None and key_of(r) in known:
            r["reason"] = "reachable on %s, but it is in your baseline" % where
        else:
            r["severity"] = "HIGH" if r["port"] in RISKY else "MEDIUM"
            hint = " (%s should not face the network)" % r["service"] if r["port"] in RISKY and r["service"] else ""
            r["reason"] = "reachable on %s%s" % (where, hint)
            if known is not None:
                r["reason"] += "; NEW since the baseline"
    return records


def removed_since(records, baseline):
    now = {key_of(r) for r in records}
    return sorted(k for k in baseline if k not in now)


def load_baseline(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    items = data.get("listeners") if isinstance(data, dict) else data
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise ValueError("baseline must be a JSON list of 'proto/port/scope' strings")
    return items


def save_baseline(path, records):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"listeners": sorted({key_of(r) for r in records if r["scope"] != "local"})}, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not 0 < int(part) < 65536:
            raise ValueError("not a port number: %r" % part)
        ports.add(int(part))
    return ports


def render(r):
    who = "%s (pid %s)" % (r["process"], r["pid"]) if r["process"] else "process unknown (try sudo for other users' sockets)"
    svc = " %s" % r["service"] if r["service"] else ""
    return "%-6s %-3s %-22s%-14s %s\n         %s" % (r["severity"], r["proto"], "%s:%d" % (r["address"], r["port"]), svc, who, r["reason"])


def main(argv=None, runner=run_command, which=shutil.which):
    ap = argparse.ArgumentParser(description="Show what is listening on this machine and who can reach it.")
    ap.add_argument("--allow", default="", metavar="PORTS", help="comma-separated ports you expect to be reachable, e.g. 22,443")
    ap.add_argument("--baseline", metavar="FILE", help="compare with a saved baseline; unknown network listeners are findings")
    ap.add_argument("--write-baseline", metavar="FILE", help="save the current network-reachable listeners and exit 0")
    ap.add_argument("--tcp-only", action="store_true", help="ignore UDP sockets (many desktop apps open random UDP ports)")
    ap.add_argument("--all", action="store_true", help="also show listeners that are only reachable locally")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    try:
        allow = parse_ports(args.allow)
        baseline = load_baseline(args.baseline) if args.baseline else None
        records, tool = collect(runner, which)
    except (ValueError, OSError) as exc:
        print("listenwatch: %s" % exc, file=sys.stderr)
        return 2
    except (RuntimeError, subprocess.SubprocessError) as exc:
        print("listenwatch: could not list sockets: %s" % exc, file=sys.stderr)
        return 2
    if args.tcp_only:
        records = [r for r in records if r["proto"] == "tcp"]
    if args.write_baseline:
        save_baseline(args.write_baseline, records)
        print("listenwatch: baseline of %d network-reachable listener(s) written to %s" % (
            sum(1 for r in records if r["scope"] != "local"), args.write_baseline), file=sys.stderr)
        return 0
    assess(records, allow, baseline)
    gone = removed_since(records, baseline) if baseline is not None else []
    findings = [r for r in records if r["severity"] != "OK"]
    shown = records if args.all else [r for r in records if r["scope"] != "local"]
    if args.json:
        print(json.dumps({"tool": tool, "listeners": shown, "removed_since_baseline": gone,
                          "findings": len(findings)}, indent=2))
    else:
        for r in sorted(shown, key=lambda r: ({"HIGH": 0, "MEDIUM": 1, "OK": 2}[r["severity"]], r["port"])):
            print(render(r))
        for key in gone:
            print("GONE   %s (was in the baseline, no longer listening)" % key)
        local = sum(1 for r in records if r["scope"] == "local")
        print("listenwatch: %d network-reachable listener(s), %d local-only, %d finding(s) (via %s)" % (
            len(records) - local, local, len(findings), tool), file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
