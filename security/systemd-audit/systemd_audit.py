#!/usr/bin/env python3
"""systemd-audit: lint systemd service files for missing hardening and risky settings. Offline and read-only: it never
runs systemctl and never starts anything.

Exit codes: 0 nothing at or above --fail-on, 1 findings at or above --fail-on, 2 usage or input error.
"""
import argparse
import json
import os
import re
import shlex
import sys

__version__ = "1.0.0"

SEVERITIES = ["info", "low", "medium", "high"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_SIZE = 1024 * 1024
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
HOME_DIRS = ("/home/", "/Users/")
EXEC_KEYS = ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "ExecCondition")
DANGEROUS_CAPS = {"CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO", "CAP_DAC_OVERRIDE",
                  "CAP_DAC_READ_SEARCH", "CAP_BPF", "CAP_SETUID", "CAP_SETGID", "CAP_SYS_BOOT"}
SECRET_NAME = re.compile(r"(?i)(passw(or)?d|passphrase|secret|token|api_?key|access_?key|private_?key|credential)")
PLACEHOLDER = re.compile(r"(?i)^(|changeme|change-me|todo|xxx+|none|null|<.*>|\$\{?\w+\}?|%[a-z].*|your[-_].*)$")
YES = {"yes", "true", "on", "1"}

RULES = {
    "SD001": ("medium", "service runs as root"),
    "SD002": ("medium", "NoNewPrivileges is not enabled"),
    "SD003": ("medium", "ProtectSystem is not strict or full"),
    "SD004": ("medium", "ProtectHome is not enabled"),
    "SD005": ("low", "PrivateTmp is not enabled"),
    "SD006": ("low", "PrivateDevices is not enabled"),
    "SD007": ("low", "CapabilityBoundingSet is not restricted"),
    "SD008": ("low", "SystemCallFilter is not set"),
    "SD009": ("low", "RestrictAddressFamilies is not set"),
    "SD010": ("low", "kernel protections are missing"),
    "SD011": ("low", "RestrictSUIDSGID is not enabled"),
    "SD020": ("high", "a program is started from a world-writable directory"),
    "SD021": ("medium", "a root service starts a program from a user's home directory"),
    "SD022": ("medium", "a command runs with full privileges (prefix + or !)"),
    "SD023": ("high", "a secret is written in plain text in the unit file"),
    "SD024": ("high", "dangerous ambient capability"),
    "SD025": ("medium", "EnvironmentFile is read from a world-writable directory"),
    "SD026": ("info", "line could not be parsed"),
}
# hardening settings that make up the score: rule, weight
SCORED = ("SD001", "SD002", "SD003", "SD004", "SD005", "SD006", "SD007", "SD008", "SD009", "SD010", "SD011")
WEIGHT = {"SD001": 3, "SD002": 2, "SD003": 2, "SD004": 2}
FIX = {
    "SD001": "Set User= to a dedicated account, or DynamicUser=yes.",
    "SD002": "NoNewPrivileges=yes stops the process and its children from gaining privileges through setuid programs.",
    "SD003": "ProtectSystem=strict makes the file system read-only except for what ReadWritePaths= allows.",
    "SD004": "ProtectHome=yes hides /home, /root and /run/user from the service.",
    "SD005": "PrivateTmp=yes gives the service its own /tmp.",
    "SD006": "PrivateDevices=yes hides physical devices.",
    "SD007": "CapabilityBoundingSet= lists only the capabilities the service needs (empty means none).",
    "SD008": "SystemCallFilter=@system-service allows the usual system calls and blocks the rest.",
    "SD009": "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX (or fewer).",
    "SD010": "ProtectKernelTunables=yes, ProtectKernelModules=yes and ProtectControlGroups=yes.",
    "SD011": "RestrictSUIDSGID=yes stops the service from creating setuid files.",
    "SD020": "Install the program in a root-owned directory such as /usr/local/bin or /opt.",
    "SD021": "Install the program outside /home, or run the service as that user (User=).",
    "SD022": "Remove the prefix if the command does not need to bypass User= and the sandbox.",
    "SD023": "Use LoadCredential= or an EnvironmentFile= readable only by root; unit files are world-readable.",
    "SD024": "Drop the capability, or use a narrower one.",
    "SD025": "Keep the file in a root-owned directory such as /etc.",
    "SD026": "Check the syntax with systemd-analyze verify.",
}


class UnitError(Exception):
    pass


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_SIZE:
            raise UnitError("%s: larger than %d bytes" % (path, MAX_SIZE))
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except OSError as exc:
        raise UnitError("%s: %s" % (path, exc.strerror or exc))


def parse(text, path):
    """Return (entries, bad): entries are (section, key, value, path, line); bad are (path, line, text)."""
    entries, bad = [], []
    section = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i + 1
        line = lines[i]
        i += 1
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        while s.endswith("\\") and i < len(lines):
            s = s[:-1].rstrip()
            nxt = lines[i].strip()
            i += 1
            if nxt and nxt[0] in "#;":              # comment lines inside a continuation are ignored
                s += " \\" if i < len(lines) else ""
                continue
            s += " " + nxt
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip()
            continue
        if "=" not in s or section is None:
            bad.append((path, start, s[:80]))
            continue
        key, value = s.split("=", 1)
        entries.append((section, key.strip(), value.strip(), path, start))
    return entries, bad


class Unit:
    """Merged settings of one unit and its drop-ins; an empty assignment resets a list, as in systemd."""
    def __init__(self, name, entries):
        self.name = name
        self.values = {}
        for section, key, value, path, line in entries:
            if section != "Service":
                continue
            cur = self.values.setdefault(key, [])
            if value == "":
                del cur[:]
            else:
                cur.append((value, path, line))
        self.has_service = any(e[0] == "Service" for e in entries)

    def last(self, key):
        v = self.values.get(key)
        return v[-1][0] if v else None

    def where(self, key):
        v = self.values.get(key)
        return v[-1][1:] if v else (None, None)

    def yes(self, key):
        v = self.last(key)
        return v is not None and v.lower() in YES


def words(value):
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def audit(unit):
    """Return (findings, score). findings: dicts with rule, severity, message, file, line."""
    found = []

    def add(rule, message, where=(None, None), severity=None):
        found.append({"unit": unit.name, "rule": rule, "severity": severity or RULES[rule][0], "message": message,
                      "fix": FIX[rule], "file": where[0], "line": where[1]})

    dynamic = unit.yes("DynamicUser")
    user = (unit.last("User") or "").strip()
    root = not dynamic and user in ("", "root", "0")
    protect_system = (unit.last("ProtectSystem") or "").lower()
    caps = unit.values.get("CapabilityBoundingSet")
    sandboxed = (unit.yes("NoNewPrivileges") or protect_system in ("strict", "full") or unit.yes("PrivateTmp") or
                 caps is not None or dynamic)

    if root:
        add("SD001", "no User= is set, so the service runs as root" if not user else "User=%s" % user,
            unit.where("User"), "medium" if sandboxed else "high")
    if not (dynamic or unit.yes("NoNewPrivileges")):
        add("SD002", "processes can gain privileges through setuid programs")
    if not (dynamic or protect_system in ("strict", "full")):
        add("SD003", "ProtectSystem is %s" % (protect_system or "not set"), unit.where("ProtectSystem"))
    if not (dynamic or (unit.last("ProtectHome") or "").lower() in ("yes", "true", "on", "1", "read-only", "tmpfs")):
        add("SD004", "the service can read users' home directories")
    if not (dynamic or unit.yes("PrivateTmp") or (unit.last("PrivateTmp") or "").lower() == "disconnected"):
        add("SD005", "the service shares /tmp with the whole system")
    if not unit.yes("PrivateDevices"):
        add("SD006", "the service can see physical devices")
    if caps is None:
        add("SD007", "every capability stays available" if root else "not set (no effect on an ordinary user, but cheap to add)",
            severity="medium" if root else "low")
    elif root and any(c == "CAP_SYS_ADMIN" for v, _p, _l in caps for c in v.split()) and not any(v.startswith("~") for v, _p, _l in caps):
        add("SD007", "CapabilityBoundingSet keeps CAP_SYS_ADMIN, which is close to root", unit.where("CapabilityBoundingSet"), "medium")
    if not unit.values.get("SystemCallFilter"):
        add("SD008", "all system calls are allowed")
    if not unit.values.get("RestrictAddressFamilies"):
        add("SD009", "the service can open any kind of socket")
    missing = [k for k in ("ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups") if not unit.yes(k)]
    if missing:
        add("SD010", "missing: " + ", ".join(missing))
    if not (dynamic or unit.yes("RestrictSUIDSGID")):
        add("SD011", "the service can create setuid files")

    for key in EXEC_KEYS:
        for value, path, line in unit.values.get(key, []):
            m = re.match(r"^([@\-:+!|]*)(.*)$", value)
            prefix, rest = m.group(1), m.group(2)
            argv = words(rest)
            if not argv:
                continue
            program = argv[0]
            if program.startswith(TMP_DIRS):
                add("SD020", "%s starts %s" % (key, program), (path, line))
            elif root and program.startswith(HOME_DIRS):
                add("SD021", "%s starts %s" % (key, program), (path, line))
            if "+" in prefix:
                add("SD022", "%s uses '+': it ignores User= and the sandbox" % key, (path, line))
            elif "!" in prefix and not root:
                add("SD022", "%s uses '!': it runs with elevated privileges" % key, (path, line), "low")

    for value, path, line in unit.values.get("Environment", []):
        for item in words(value):
            name, sep, val = item.partition("=")
            if sep and SECRET_NAME.search(name) and not name.upper().endswith(("_FILE", "_PATH")) \
                    and not val.startswith("/") and not PLACEHOLDER.match(val.strip()):
                add("SD023", "Environment= sets %s (value not shown)" % name, (path, line))
    for value, path, line in unit.values.get("EnvironmentFile", []):
        if value.lstrip("-").startswith(TMP_DIRS):
            add("SD025", "EnvironmentFile=%s" % value, (path, line))
    for value, path, line in unit.values.get("AmbientCapabilities", []):
        if value.startswith("~"):
            continue
        bad = sorted(set(value.split()) & DANGEROUS_CAPS)
        if bad:
            add("SD024", "AmbientCapabilities=%s" % " ".join(bad), (path, line))

    failed = {f["rule"] for f in found}
    total = sum(WEIGHT.get(r, 1) for r in SCORED)
    lost = sum(WEIGHT.get(r, 1) for r in SCORED if r in failed)
    score = int(round(100.0 * (total - lost) / total))
    return found, score


def grade(score):
    return "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"


def collect(paths):
    """Return (service files, missing paths). Directories are searched (not recursively into drop-in folders)."""
    files, missing, seen = [], [], set()

    def add(p):
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            files.append(p)
    for p in paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                full = os.path.join(p, name)
                if name.endswith(".service") and os.path.isfile(full):
                    add(full)
        elif os.path.isfile(p):
            add(p)
        else:
            missing.append(p)
    return files, missing


def masked(path):
    return os.path.realpath(path) == os.devnull or (os.path.isfile(path) and os.path.getsize(path) == 0)


def dropins(path):
    """Drop-in .conf files for a unit, in the order systemd applies them (type-wide first, then by name)."""
    folder, name = os.path.split(path)
    dirs = [os.path.join(folder, "service.d")]
    m = re.match(r"^(.+@)[^@]*\.service$", name)
    if m:
        dirs.append(os.path.join(folder, m.group(1) + ".service.d"))
    dirs.append(os.path.join(folder, name + ".d"))
    out = {}
    for d in dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".conf"):
                    out[f] = os.path.join(d, f)      # a more specific directory overrides the same file name
    return [out[f] for f in sorted(out)]


def load_unit(path):
    entries, bad = parse(read_text(path), path)
    for d in dropins(path):
        e, b = parse(read_text(d), d)
        entries += e
        bad += b
    return Unit(os.path.basename(path), entries), bad


def build_parser():
    ap = argparse.ArgumentParser(prog="systemd-audit", description="Lint systemd service files for missing hardening and risky settings.")
    ap.add_argument("paths", nargs="*", help="service files or folders (default: /etc/systemd/system)")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low", help="show findings at or above this level (default low)")
    ap.add_argument("--fail-on", choices=SEVERITIES[1:] + ["never"], default="high", help="exit 1 at or above this level (default high)")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule, e.g. SD009 (repeatable)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--version", action="version", version="systemd-audit " + __version__)
    return ap


def main(argv=None, out=None):
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for rid in sorted(RULES):
            out.write("%s  %-6s  %s\n" % (rid, RULES[rid][0], RULES[rid][1]))
        return 0
    unknown = [r for r in args.ignore if r not in RULES]
    if unknown:
        sys.stderr.write("systemd-audit: error: unknown rule(s): %s\n" % ", ".join(unknown))
        return 2
    paths = args.paths or ["/etc/systemd/system"]
    files, missing = collect(paths)
    for m in missing:
        sys.stderr.write("systemd-audit: error: no such file or directory: %s\n" % m)
    if missing:
        return 2
    if not files:
        sys.stderr.write("systemd-audit: error: no .service files found in %s\n" % ", ".join(paths))
        return 2

    units, skipped, all_findings = [], [], []
    for path in files:
        if masked(path):
            skipped.append((path, "masked or empty"))
            continue
        try:
            unit, bad = load_unit(path)
        except UnitError as exc:
            sys.stderr.write("systemd-audit: error: %s\n" % exc)
            return 2
        if not unit.has_service:
            skipped.append((path, "no [Service] section"))
            continue
        found, score = audit(unit)
        for p, line, text in bad:
            found.append({"unit": unit.name, "rule": "SD026", "severity": "info", "message": "not a key=value line: %s" % text,
                          "fix": FIX["SD026"], "file": p, "line": line})
        found = [f for f in found if f["rule"] not in args.ignore]
        found.sort(key=lambda f: (-RANK[f["severity"]], f["rule"]))
        shown = [f for f in found if RANK[f["severity"]] >= RANK[args.min_severity]]
        units.append({"unit": unit.name, "file": path, "score": score, "grade": grade(score), "findings": shown})
        all_findings += found

    if args.json:
        out.write(json.dumps({"units": units, "skipped": [{"file": p, "reason": r} for p, r in skipped]}, indent=2) + "\n")
    else:
        for u in units:
            out.write("%s  score %d/100 (grade %s)\n" % (u["file"], u["score"], u["grade"]))
            for f in u["findings"]:
                loc = ""
                if f["file"]:
                    loc = "  [%s:%d]" % (os.path.basename(f["file"]), f["line"]) if f["file"] != u["file"] else "  [line %d]" % f["line"]
                out.write("  %-6s %s %s%s\n" % (f["severity"].upper(), f["rule"], f["message"], loc))
                out.write("         fix: %s\n" % f["fix"])
            if not u["findings"]:
                out.write("  nothing at or above %s\n" % args.min_severity)
        for p, r in skipped:
            out.write("%s  skipped: %s\n" % (p, r))
        counts = {s: sum(1 for f in all_findings if f["severity"] == s) for s in SEVERITIES}
        out.write("\n%d unit(s): %s\n" % (len(units), ", ".join("%d %s" % (counts[s], s) for s in reversed(SEVERITIES) if counts[s]) or "no findings"))
        out.write("Checks the file only: a setting that breaks the service is not detected. Test with systemctl after changing it.\n")
    if args.fail_on != "never" and any(RANK[f["severity"]] >= RANK[args.fail_on] for f in all_findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
