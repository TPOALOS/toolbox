#!/usr/bin/env python3
"""signcheck: audit commit-signing hygiene of a git repository (read-only).

Calls `git log`, `git rev-parse` and `git config --get` only. Never modifies the repository and
never runs hooks. Exit codes: 0 ok (or no policy requested), 1 policy failed, 2 usage or git error.
Standard library only.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

__version__ = "1.0.0"

FIELD_SEP = b"\x1f"
RECORD_SEP = b"\x00"
LOG_FORMAT = "%H%x1f%P%x1f%G?%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%at%x1f%ct%x1f%GK"
N_FIELDS = 10
MAX_RECORD = 1024 * 1024
MAX_STDERR = 4096

# %G? letter -> (status name, has_signature, valid)
STATUS = {
    "G": ("good", True, True),
    "U": ("good-untrusted", True, True),
    "B": ("bad", True, False),
    "E": ("unknown-key", True, False),
    "X": ("expired", True, False),
    "Y": ("expired-key", True, False),
    "R": ("revoked", True, False),
    "N": ("missing", False, False),
}
STATUS_ORDER = ["good", "good-untrusted", "bad", "unknown-key", "expired", "expired-key", "revoked", "missing", "other"]

_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_HASH = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def sanitize(text, limit=None):
    """Make text safe for a terminal: control characters become \\xNN."""
    def rep(m):
        c = ord(m.group(0))
        return "\\x%02x" % c if c < 256 else "\\u%04x" % c
    out = _CTRL.sub(rep, text)
    if limit and len(out) > limit:
        out = out[:limit - 3] + "..."
    return out


# --------------------------------------------------------------------------- git access

class StaticResult(object):
    """Result of a runner call with already-known output. Also what test runners return."""

    def __init__(self, returncode, stdout=b"", stderr="", chunk=65536):
        self.returncode = returncode
        self.stderr = stderr
        self._out = stdout
        self._chunk = chunk

    def chunks(self):
        data = self._out
        for i in range(0, len(data), self._chunk):
            yield data[i:i + self._chunk]


class StreamResult(object):
    """Streaming result of a real git process. returncode and stderr are valid once chunks() is exhausted."""

    def __init__(self, cmd, env):
        self._cmd = cmd
        self._env = env
        self.returncode = None
        self.stderr = ""

    def chunks(self):
        errf = tempfile.TemporaryFile()
        try:
            try:
                proc = subprocess.Popen(self._cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=errf, env=self._env)
            except OSError as exc:
                self.returncode = 127
                self.stderr = "cannot run git: %s" % (exc.strerror or exc)
                return
            try:
                while True:
                    data = proc.stdout.read(65536)
                    if not data:
                        break
                    yield data
                self.returncode = proc.wait()
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()
            errf.seek(0)
            self.stderr = errf.read(MAX_STDERR).decode("utf-8", "replace").strip()
        finally:
            errf.close()


class GitRunner(object):
    """Runs `git -C REPO <args>` with a hardened environment. Read-only subcommands only."""

    ALLOWED = ("log", "rev-parse", "config")

    def __init__(self, repo, git="git", env=None):
        self.repo = repo
        self.git = git
        base = dict(os.environ if env is None else env)
        base["GIT_OPTIONAL_LOCKS"] = "0"
        base["GIT_TERMINAL_PROMPT"] = "0"
        base["LC_ALL"] = "C"
        base.pop("GIT_EXTERNAL_DIFF", None)
        self.env = base

    def __call__(self, args):
        sub = None
        i = 0
        while i < len(args):
            if args[i] == "-c":
                i += 2
                continue
            if not args[i].startswith("-"):
                sub = args[i]
                break
            i += 1
        if sub not in self.ALLOWED:
            raise ValueError("refusing to run a git command outside the read-only allowlist")
        return StreamResult([self.git, "-C", self.repo] + list(args), self.env)


def collect(runner, args):
    """Run a small command and return (returncode, stdout_text, stderr)."""
    res = runner(args)
    out = b"".join(res.chunks())
    return res.returncode, out.decode("utf-8", "replace"), res.stderr or ""


SAFE_PREFIX = ["--no-pager", "-c", "core.hooksPath=/dev/null"]
# A hostile repository could set gpg.program to any executable, and `git log` runs it to verify
# signatures. Command-line config wins over repository config, so pin the programs.
GPG_PINS = ["-c", "gpg.program=gpg", "-c", "gpg.openpgp.program=gpg",
            "-c", "gpg.x509.program=gpgsm", "-c", "gpg.ssh.program=ssh-keygen",
            "-c", "log.showSignature=false"]


def read_config(runner):
    """Report signing-related configuration. user.signingkey is never returned, only whether it is set."""
    cfg = {}
    for key in ("commit.gpgsign", "gpg.format", "user.signingkey"):
        rc, out, err = collect(runner, SAFE_PREFIX + ["config", "--get", key])
        if rc == 0:
            value = out.strip()
            if key == "user.signingkey":
                cfg[key] = {"set": True, "value": "(hidden)"}
            elif key == "commit.gpgsign":
                cfg[key] = {"set": True, "value": value.lower() in ("true", "yes", "on", "1"),
                            "raw": sanitize(value, 40)}
            else:
                cfg[key] = {"set": True, "value": sanitize(value, 40)}
        elif rc == 1:
            cfg[key] = {"set": False, "value": None}
        else:
            cfg[key] = {"set": None, "value": None, "error": sanitize(err, 120) or "git config failed"}
    return cfg


# --------------------------------------------------------------------------- parsing

def parse_record(rec):
    """Parse one NUL-terminated log record. Returns a dict or None when malformed."""
    rec = rec.lstrip(b"\n").rstrip(b"\x00")
    fields = rec.split(FIELD_SEP)
    if len(fields) != N_FIELDS:
        return None
    h = fields[0].decode("ascii", "replace")
    if not _HASH.match(h):
        return None
    try:
        at = int(fields[7])
        ct = int(fields[8])
    except ValueError:
        return None
    parents = fields[1].decode("ascii", "replace").split()
    letter = fields[2].decode("ascii", "replace")
    status, has_sig, valid = STATUS.get(letter, ("other", False, False))
    if letter not in STATUS:
        has_sig = bool(letter)
    dec = lambda b: b.decode("utf-8", "replace")
    return {
        "hash": h, "parents": parents, "letter": letter, "status": status,
        "has_signature": has_sig, "valid": valid,
        "author_name": dec(fields[3]), "author_email": dec(fields[4]),
        "committer_name": dec(fields[5]), "committer_email": dec(fields[6]),
        "author_time": at, "commit_time": ct, "key": dec(fields[9]),
    }


def iter_records(result):
    """Stream records out of a runner result without holding the whole history in memory."""
    buf = b""
    for chunk in result.chunks():
        buf += chunk
        if RECORD_SEP in buf:
            parts = buf.split(RECORD_SEP)
            buf = parts.pop()
            for p in parts:
                if p.strip(b"\n"):
                    yield p
        if len(buf) > MAX_RECORD:
            raise ValueError("git produced a record larger than %d bytes; aborting" % MAX_RECORD)
    if buf.strip(b"\n"):
        yield buf


# --------------------------------------------------------------------------- audit

def norm_ident(s):
    return " ".join(s.split()).lower()


class Audit(object):
    def __init__(self, max_skew_seconds, max_list, list_mode, max_authors):
        self.skew = max_skew_seconds
        self.max_list = max_list
        self.list_mode = list_mode
        self.max_authors = max_authors
        self.total = 0
        self.malformed = 0
        self.status_counts = {}
        self.signed = 0
        self.valid = 0
        self.merges = 0
        self.unsigned_merges = 0
        self.mismatch = 0
        self.skewed = 0
        self.authors = {}
        self.rows = []
        self.rows_omitted = 0
        self.warn_lists = {"unsigned_merges": [], "identity_mismatch": [], "date_skew": []}

    def add(self, c):
        self.total += 1
        st = c["status"]
        self.status_counts[st] = self.status_counts.get(st, 0) + 1
        if c["has_signature"]:
            self.signed += 1
        if c["valid"]:
            self.valid += 1
        flags = []
        is_merge = len(c["parents"]) > 1
        if is_merge:
            self.merges += 1
            if st == "missing":
                self.unsigned_merges += 1
                flags.append("unsigned-merge")
        a_email, c_email = norm_ident(c["author_email"]), norm_ident(c["committer_email"])
        a_name, c_name = norm_ident(c["author_name"]), norm_ident(c["committer_name"])
        if a_email != c_email or a_name != c_name:
            self.mismatch += 1
            flags.append("identity-mismatch" if a_email != c_email else "name-mismatch")
        delta = abs(c["commit_time"] - c["author_time"])
        if self.skew and delta > self.skew:
            self.skewed += 1
            flags.append("date-skew")
        key = a_email or ("(no email) " + a_name)
        rec = self.authors.get(key)
        if rec is None:
            rec = self.authors[key] = {"name": c["author_name"], "email": c["author_email"],
                                       "commits": 0, "valid": 0, "signed": 0, "missing": 0}
        rec["commits"] += 1
        rec["valid"] += 1 if c["valid"] else 0
        rec["signed"] += 1 if c["has_signature"] else 0
        rec["missing"] += 1 if st == "missing" else 0

        row = {"hash": c["hash"], "status": st, "merge": is_merge, "flags": flags,
               "author": sanitize("%s <%s>" % (c["author_name"], c["author_email"]), 80),
               "committer": sanitize("%s <%s>" % (c["committer_name"], c["committer_email"]), 80),
               "date_delta_seconds": delta}
        if c["key"] and st not in ("good", "missing"):
            row["key"] = sanitize(c["key"], 40)
        for flag, name in (("unsigned-merge", "unsigned_merges"), ("date-skew", "date_skew")):
            if flag in flags and (not self.max_list or len(self.warn_lists[name]) < self.max_list):
                self.warn_lists[name].append(c["hash"])
        if ("identity-mismatch" in flags or "name-mismatch" in flags) and (
                not self.max_list or len(self.warn_lists["identity_mismatch"]) < self.max_list):
            self.warn_lists["identity_mismatch"].append(c["hash"])
        show = self.list_mode == "all" or (self.list_mode == "problems" and (not c["valid"] or flags))
        if show:
            if not self.max_list or len(self.rows) < self.max_list:
                self.rows.append(row)
            else:
                self.rows_omitted += 1


def pct(n, d):
    return None if not d else round(100.0 * n / d, 1)


def build_log_args(rev, since, max_count, pin):
    args = list(SAFE_PREFIX)
    if pin:
        args += GPG_PINS
    args += ["log", "-z", "--format=" + LOG_FORMAT]
    if since:
        args.append("--since=" + since)
    if max_count:
        args.append("--max-count=%d" % max_count)
    args += [rev, "--"]
    return args


def audit_repo(repo, runner, rev="HEAD", since=None, max_count=0, max_skew_days=7.0, list_mode="problems",
               max_list=100, max_authors=50, trust_repo_config=False, rev_explicit=False):
    """Run the audit. Raises ValueError on git or usage errors."""
    if rev.startswith("-") or (since and since.startswith("-")):
        raise ValueError("revision and --since must not start with '-'")
    rc, out, err = collect(runner, SAFE_PREFIX + ["rev-parse", "--git-dir"])
    if rc != 0:
        raise ValueError("not a usable git repository: %s" % (sanitize(err, 200) or "git rev-parse failed"))
    rc, out, err = collect(runner, SAFE_PREFIX + ["rev-parse", "--is-shallow-repository"])
    shallow = rc == 0 and out.strip() == "true"
    config = read_config(runner)

    audit = Audit(int(max_skew_days * 86400), max_list, list_mode, max_authors)
    empty = False
    if not rev_explicit:
        rc, out, err = collect(runner, SAFE_PREFIX + ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        if rc != 0:
            empty = True
    git_error = None
    if not empty:
        result = runner(build_log_args(rev, since, max_count, not trust_repo_config))
        for rec in iter_records(result):
            c = parse_record(rec)
            if c is None:
                audit.malformed += 1
                continue
            audit.add(c)
        if result.returncode not in (0, None):
            git_error = sanitize(result.stderr, 300) or "git log failed (exit %s)" % result.returncode
    if git_error:
        raise ValueError("git log failed: %s" % git_error)

    authors = sorted(audit.authors.values(), key=lambda a: (-a["commits"], a["email"]))
    n_authors = len(authors)
    if max_authors:
        authors = authors[:max_authors]
    counts = dict((s, audit.status_counts[s]) for s in STATUS_ORDER if s in audit.status_counts)
    return {
        "tool": "signcheck", "version": __version__,
        "repository": sanitize(repo),
        "range": {"rev": sanitize(rev), "since": since, "max": max_count or None},
        "empty_repository": empty,
        "shallow": shallow,
        "gpg_in_path": bool(_which("gpg")),
        "config": config,
        "summary": {
            "commits": audit.total, "malformed_records": audit.malformed,
            "status_counts": counts,
            "signed_present": audit.signed, "signed_present_percent": pct(audit.signed, audit.total),
            "valid": audit.valid, "valid_percent": pct(audit.valid, audit.total),
            "merges": audit.merges, "unsigned_merges": audit.unsigned_merges,
            "identity_mismatches": audit.mismatch,
            "date_skew_commits": audit.skewed, "date_skew_threshold_days": max_skew_days,
        },
        "warnings": audit.warn_lists,
        "commits": audit.rows,
        "commits_omitted": audit.rows_omitted,
        "authors": [{"author": sanitize("%s <%s>" % (a["name"], a["email"]), 80), "commits": a["commits"],
                     "valid": a["valid"], "signed_present": a["signed"], "missing": a["missing"],
                     "valid_percent": pct(a["valid"], a["commits"])} for a in authors],
        "authors_total": n_authors,
    }


def _which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if d and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def evaluate(report, require_signed, min_percent, presence_only, fail_on_warnings):
    """Return a list of policy failure messages (empty means pass)."""
    s = report["summary"]
    fails = []
    total = s["commits"]
    good = s["signed_present"] if presence_only else s["valid"]
    what = "a signature" if presence_only else "a valid signature"
    if total:
        if require_signed and good < total:
            fails.append("%d of %d commits do not have %s" % (total - good, total, what))
        if min_percent is not None:
            p = 100.0 * good / total
            if p < min_percent:
                fails.append("%.1f%% of commits have %s, below the required %.1f%%" % (p, what, min_percent))
        if fail_on_warnings and (s["unsigned_merges"] or s["identity_mismatches"] or s["date_skew_commits"]):
            fails.append("warnings present (unsigned merges %d, identity mismatches %d, date skew %d)" % (
                s["unsigned_merges"], s["identity_mismatches"], s["date_skew_commits"]))
    return fails


# --------------------------------------------------------------------------- output

def fmt_pct(p):
    return "n/a" if p is None else "%.1f%%" % p


def render_text(report, fails):
    out = []
    r = report["range"]
    desc = r["rev"]
    if r["since"]:
        desc += ", since " + sanitize(r["since"])
    if r["max"]:
        desc += ", max %d" % r["max"]
    out.append("signcheck: %s (%s)" % (report["repository"], desc))
    cfg = report["config"]

    def show(key):
        e = cfg[key]
        if e["set"] is None:
            return "error"
        if not e["set"]:
            return "unset"
        if key == "user.signingkey":
            return "set (value hidden)"
        return str(e["value"]).lower() if isinstance(e["value"], bool) else str(e["value"])
    out.append("config: commit.gpgsign=%s  gpg.format=%s  user.signingkey=%s" % (
        show("commit.gpgsign"), show("gpg.format"), show("user.signingkey")))
    if not report["gpg_in_path"] and cfg["gpg.format"].get("value") not in ("ssh",):
        out.append("note: gpg not found in PATH; signatures made with GnuPG cannot be verified and may read as missing")
    if report["shallow"]:
        out.append("note: shallow clone, history is truncated; results cover only the commits present")
    if report["empty_repository"]:
        out.append("note: repository has no commits yet")
    s = report["summary"]
    if report["commits"]:
        out.append("")
        out.append("Commits")
        for row in report["commits"]:
            flags = (" " + ",".join(row["flags"])) if row["flags"] else ""
            key = (" key=" + row["key"]) if row.get("key") else ""
            out.append("  %s  %-14s %s%s%s%s" % (row["hash"][:10], row["status"], row["author"],
                                               " [merge]" if row["merge"] else "", key, flags))
        if report["commits_omitted"]:
            out.append("  ... %d more not listed (--max-list)" % report["commits_omitted"])
    out.append("")
    out.append("Summary")
    out.append("  commits examined      %d" % s["commits"])
    out.append("  valid signature       %d (%s)" % (s["valid"], fmt_pct(s["valid_percent"])))
    out.append("  signature present     %d (%s)" % (s["signed_present"], fmt_pct(s["signed_present_percent"])))
    if s["status_counts"]:
        out.append("  by status             " + ", ".join("%s %d" % (k, v) for k, v in s["status_counts"].items()))
    out.append("  merge commits         %d (unsigned: %d)" % (s["merges"], s["unsigned_merges"]))
    out.append("  identity mismatches   %d (author differs from committer)" % s["identity_mismatches"])
    out.append("  date skew > %g day(s)  %d" % (s["date_skew_threshold_days"], s["date_skew_commits"]))
    if s["malformed_records"]:
        out.append("  malformed records     %d (skipped)" % s["malformed_records"])
    if report["authors"]:
        out.append("")
        out.append("Per author")
        out.append("  %-44s %7s %7s %7s %7s" % ("author", "commits", "valid", "missing", "valid%"))
        for a in report["authors"]:
            out.append("  %-44s %7d %7d %7d %7s" % (a["author"][:44], a["commits"], a["valid"], a["missing"],
                                                   fmt_pct(a["valid_percent"])))
        if report["authors_total"] > len(report["authors"]):
            out.append("  ... %d more author(s) not listed (--max-authors)" % (report["authors_total"] - len(report["authors"])))
    out.append("")
    if fails:
        out.append("FAIL")
        for f in fails:
            out.append("  " + f)
    else:
        out.append("OK")
    return "\n".join(out)


def build_parser():
    p = argparse.ArgumentParser(
        prog="signcheck",
        description="Audit commit-signing hygiene of a git repository. Read-only. "
                    "Exit 0 ok, 1 policy failed (needs --require-signed / --min-signed-percent / --fail-on-warnings), 2 error.")
    p.add_argument("rev", nargs="?", default=None, help="revision or range, e.g. main..HEAD (default HEAD)")
    p.add_argument("-C", "--repo", default=".", metavar="PATH", help="repository path (default: current directory)")
    p.add_argument("--since", metavar="DATE", help="only commits more recent than DATE (git date syntax)")
    p.add_argument("--max", type=int, default=0, metavar="N", help="examine at most N commits")
    p.add_argument("--require-signed", action="store_true", help="exit 1 unless every commit has a valid signature")
    p.add_argument("--min-signed-percent", type=float, metavar="P", help="exit 1 if fewer than P%% of commits have a valid signature")
    p.add_argument("--presence-only", action="store_true",
                   help="for the two options above, count any signature (even bad or unverifiable) instead of a valid one")
    p.add_argument("--fail-on-warnings", action="store_true",
                   help="exit 1 on unsigned merges, identity mismatches or date skew")
    p.add_argument("--max-skew-days", type=float, default=7.0, metavar="D",
                   help="flag commits whose committer and author dates differ by more than D days (default 7, 0 disables)")
    p.add_argument("--list", choices=("problems", "all", "none"), default="problems", dest="list_mode",
                   help="which commits to list (default problems)")
    p.add_argument("--max-list", type=int, default=100, metavar="N", help="list at most N commits, 0 = unlimited (default 100)")
    p.add_argument("--max-authors", type=int, default=50, metavar="N", help="show at most N authors, 0 = unlimited (default 50)")
    p.add_argument("--trust-repo-config", action="store_true",
                   help="let the repository choose the gpg/ssh-keygen programs (default pins gpg, gpgsm, ssh-keygen)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--version", action="version", version="signcheck " + __version__)
    return p


def main(argv=None, runner=None, stdout=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    out = stdout or sys.stdout
    if args.max < 0 or args.max_list < 0 or args.max_authors < 0 or args.max_skew_days < 0:
        parser.error("numeric limits must not be negative")
    if args.min_signed_percent is not None and not (0 <= args.min_signed_percent <= 100):
        parser.error("--min-signed-percent must be between 0 and 100")
    repo = args.repo
    if runner is None:
        if not os.path.isdir(repo):
            sys.stderr.write("signcheck: not a directory: %s\n" % sanitize(repo))
            return 2
        runner = GitRunner(repo)
    try:
        report = audit_repo(repo, runner, rev=args.rev or "HEAD", since=args.since, max_count=args.max,
                            max_skew_days=args.max_skew_days, list_mode=args.list_mode,
                            max_list=args.max_list, max_authors=args.max_authors,
                            trust_repo_config=args.trust_repo_config, rev_explicit=args.rev is not None)
    except ValueError as exc:
        sys.stderr.write("signcheck: %s\n" % exc)
        return 2
    fails = evaluate(report, args.require_signed, args.min_signed_percent, args.presence_only, args.fail_on_warnings)
    report["policy"] = {"require_signed": args.require_signed, "min_signed_percent": args.min_signed_percent,
                        "presence_only": args.presence_only, "fail_on_warnings": args.fail_on_warnings,
                        "passed": not fails, "failures": fails}
    if args.json:
        out.write(json.dumps(report, indent=2) + "\n")
    else:
        out.write(render_text(report, fails) + "\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
