#!/usr/bin/env python3
"""sudoers-audit: lint sudoers files for risky rules. Read-only, never runs sudo or visudo.

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or input error.
"""
import argparse
import json
import os
import re
import stat as statmod
import sys

__version__ = "1.0.0"

SEVERITIES = ["info", "low", "medium", "high"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

DEFAULT_MAX_SIZE = 1024 * 1024
MAX_LINE = 4096
MAX_LOGICAL = 65536
MAX_INCLUDE_DEPTH = 5
MAX_FILES = 200
MAX_DIR_ENTRIES = 2000

ALIAS_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
ALIAS_DEF_RE = re.compile(r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\s+(.*)$", re.S)
DEFAULTS_RE = re.compile(r"^Defaults([@:!>]\S*)?\s+(.*)$", re.S)
INCLUDE_RE = re.compile(r"^[#@](include|includedir)\s+(\S.*)$")
DIGEST_RE = re.compile(r"^(sha224|sha256|sha384|sha512):\S+\s+")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
TAG_RE = re.compile(
    r"^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|"
    r"NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*(.*)$", re.S)

ADMIN_GROUPS = {"sudo", "wheel", "admin", "root"}
RISKY_DIR_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/", "/Users/",
                      "/mnt/", "/media/", "/var/www/")
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

# basename -> (category, severity, always_applies, description)
# always_applies=True: stays at this severity even when arguments are fixed.
DANGEROUS = {}


def _reg(names, cat, sev, always, text):
    for n in names.split():
        DANGEROUS[n] = (cat, sev, always, text)


_reg("sh bash dash zsh ksh csh tcsh fish ash busybox su runuser", "shell", "high", True,
     "is a shell or can start one: granting it hands out a root shell")
_reg("vi vim view rvim nvim ex nano pico ed emacs joe visudo", "editor", "high", True,
     "editors can run commands or open other files from inside the program, which gives a root shell")
_reg("less more most pg man", "pager", "high", True,
     "pagers can run a shell command from inside the program, which gives a root shell")
_reg("python python2 python3 perl ruby php lua node nodejs awk gawk mawk nawk tclsh wish expect irb jjs",
     "interpreter", "high", False,
     "scripting interpreters can execute arbitrary commands; with unrestricted arguments this is a root shell")
_reg("env xargs find nice nohup time timeout strace ltrace gdb stdbuf setsid watch flock chroot unshare "
     "nsenter script taskset ionice run-parts setarch parallel mount", "exec-wrapper", "high", False,
     "can launch another program as root, so it can be used to run arbitrary commands")
_reg("tar zip rsync scp ssh sftp ftp git docker podman kubectl nmap tcpdump socat nc ncat netcat apt apt-get "
     "dpkg yum dnf rpm pip pip3 npm gem make systemctl journalctl mail", "tool-exec", "medium", False,
     "has options or hooks that run external programs or read/write arbitrary files, so it can often be "
     "turned into command execution")
_reg("cp mv dd tee install ln chmod chown chgrp sed curl wget usermod useradd adduser chpasswd passwd "
     "crontab", "file-write", "medium", False,
     "can modify arbitrary files or accounts when arguments are not fixed (for example overwriting "
     "/etc/passwd or a sudoers file)")
_reg("cat head tail cut sort uniq tac nl od xxd base64 grep strings diff cmp", "file-read", "low", False,
     "can read any file, such as /etc/shadow, when path arguments are not fixed")

HIGH_ENV_EXACT = {"PATH", "IFS", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND",
                  "CDPATH", "GLOBIGNORE"}
MED_ENV_EXACT = {"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT",
                 "NODE_OPTIONS", "NODE_PATH", "EDITOR", "VISUAL", "PAGER", "MANPAGER", "LESSOPEN",
                 "HOME", "SSH_AUTH_SOCK", "XAUTHORITY", "TERMCAP", "TMPDIR", "JAVA_TOOL_OPTIONS",
                 "_JAVA_OPTIONS", "CLASSPATH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "PERLLIB"}


def clean(s, limit=300):
    """Make text safe for terminals: escape control characters, cap the length."""
    out = []
    for ch in str(s):
        o = ord(ch)
        if ch in "\t":
            out.append(" ")
        elif o < 32 or o == 127 or 0x80 <= o < 0xA0 or o in (0x202E, 0x202D, 0x2066, 0x2067, 0x2068, 0x2069):
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o)
        else:
            out.append(ch)
    r = "".join(out)
    if len(r) > limit:
        r = r[:limit] + "..."
    return r


# ---------------------------------------------------------------- tokenising helpers

def split_top(s, sep):
    """Split on sep outside quotes, parentheses and backslash escapes."""
    parts, cur = [], []
    esc = q = False
    depth = 0
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if ch == '"':
            q = not q
            cur.append(ch)
            continue
        if not q:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    parts.append("".join(cur).strip())
    return parts


def find_top(s, target):
    esc = q = False
    depth = 0
    for i, ch in enumerate(s):
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == '"':
            q = not q
            continue
        if q:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == target and depth == 0:
            return i
    return -1


def balance(s):
    """Return (quote_open, paren_depth_at_end, ever_negative)."""
    esc = q = False
    depth = 0
    neg = False
    for ch in s:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == '"':
            q = not q
            continue
        if q:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                neg = True
                depth = 0
    return q, depth, neg


def strip_comment(line):
    esc = q = False
    prev = " "
    for i, ch in enumerate(line):
        if esc:
            esc = False
            prev = ch
            continue
        if ch == "\\":
            esc = True
            prev = ch
            continue
        if ch == '"':
            q = not q
        elif ch == "#" and not q:
            nxt = line[i + 1:i + 2]
            if nxt.isdigit() and (prev in " \t,(:" or i == 0):
                prev = ch
                continue  # a #uid, not a comment
            return line[:i]
        prev = ch
    return line


def cmd_tokens(s):
    toks, cur = [], []
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            cur.append(ch)
            esc = True
        elif ch in " \t":
            if cur:
                toks.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        toks.append("".join(cur))
    return toks


def has_unescaped_glob(tok):
    esc = False
    for ch in tok:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch in "*?[":
            return True
    return False


def unescape(tok):
    return re.sub(r"\\(.)", r"\1", tok)


def parse_runas(txt):
    """'(root : wheel)' content -> (users_list, groups_list)."""
    if ":" in txt:
        a, b = txt.split(":", 1)
    else:
        a, b = txt, ""
    users = [x for x in split_top(a, ",") if x]
    groups = [x for x in split_top(b, ",") if x]
    return users, groups


# ---------------------------------------------------------------- auditor

class Auditor:
    def __init__(self, use_stat=True, follow_includes=False, max_size=DEFAULT_MAX_SIZE, defaults_mode="auto"):
        self.use_stat = use_stat
        self.follow = follow_includes
        self.max_size = max_size
        self.defaults_mode = defaults_mode
        self.findings = []
        self.errors = []
        self.files = []
        self.statements = []   # (file, line, kind, data)
        self.aliases = {"User_Alias": {}, "Runas_Alias": {}, "Host_Alias": {}, "Cmnd_Alias": {}}
        self.alias_where = {}
        self.used = {k: set() for k in self.aliases}
        self.has_main = False
        self.visited = set()
        self._seen = set()
        self._cycle_reported = set()

    # -- findings
    def add(self, file, line, sev, fid, msg):
        key = (file, line, fid, msg)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({"file": clean(file), "line": line, "severity": sev, "id": fid,
                              "message": clean(msg, 500)})

    def err(self, msg):
        self.errors.append(clean(msg, 500))

    # -- loading
    def load_file(self, path, fragment=False, depth=0):
        if len(self.files) >= MAX_FILES:
            self.err("file limit (%d) reached; skipped %s" % (MAX_FILES, path))
            return
        try:
            lst = os.lstat(path)
        except OSError as e:
            self.err("cannot stat %s: %s" % (path, e.strerror or e))
            return
        try:
            real = os.path.realpath(path)
        except OSError:
            real = path
        if real in self.visited:
            return
        self.visited.add(real)
        if statmod.S_ISLNK(lst.st_mode):
            self.add(path, 0, "info", "FILE-SYMLINK", "path is a symlink; sudo follows it, so the target must be as protected as the link")
        try:
            st = os.stat(path)
        except OSError as e:
            self.err("cannot read %s: %s" % (path, e.strerror or e))
            return
        if not statmod.S_ISREG(st.st_mode):
            self.err("%s is not a regular file (skipped)" % path)
            return
        if st.st_size > self.max_size:
            self.err("%s is larger than the %d byte cap (skipped)" % (path, self.max_size))
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(self.max_size + 1)
        except OSError as e:
            self.err("cannot read %s: %s" % (path, e.strerror or e))
            return
        if len(data) > self.max_size:
            self.err("%s is larger than the %d byte cap (skipped)" % (path, self.max_size))
            return
        if self.use_stat:
            self.check_file_stat(path, st)
        incs = self.add_data(path, data, fragment)
        if self.follow and depth < MAX_INCLUDE_DEPTH:
            base = os.path.dirname(path) or "."
            for kind, target, line in incs:
                tp = target if os.path.isabs(target) else os.path.join(base, target)
                if "%h" in tp:
                    continue
                if kind == "includedir":
                    self.load_dir(tp, depth + 1)
                else:
                    self.load_file(tp, fragment=True, depth=depth + 1)
        elif self.follow and incs:
            self.err("include depth limit (%d) reached in %s" % (MAX_INCLUDE_DEPTH, path))

    def load_dir(self, path, depth=0):
        try:
            lst = os.lstat(path)
        except OSError as e:
            self.err("cannot stat directory %s: %s" % (path, e.strerror or e))
            return
        try:
            st = os.stat(path)
        except OSError as e:
            self.err("cannot stat directory %s: %s" % (path, e.strerror or e))
            return
        if not statmod.S_ISDIR(st.st_mode):
            self.err("%s is not a directory" % path)
            return
        if statmod.S_ISLNK(lst.st_mode):
            self.add(path, 0, "info", "FILE-SYMLINK", "directory is a symlink")
        if self.use_stat:
            self.check_dir_stat(path, st)
        try:
            names = sorted(os.listdir(path))
        except OSError as e:
            self.err("cannot list %s: %s" % (path, e.strerror or e))
            return
        if len(names) > MAX_DIR_ENTRIES:
            self.err("%s has more than %d entries; only the first %d were considered"
                     % (path, MAX_DIR_ENTRIES, MAX_DIR_ENTRIES))
            names = names[:MAX_DIR_ENTRIES]
        for n in names:
            full = os.path.join(path, n)
            if "." in n or n.endswith("~"):
                self.add(full, 0, "low", "DIR-FILE-IGNORED",
                         "sudo ignores files in an include directory whose name contains '.' or ends with '~'; "
                         "this file has no effect (and is often a forgotten leftover)")
                continue
            try:
                m = os.stat(full).st_mode
            except OSError:
                self.err("cannot stat %s" % full)
                continue
            if statmod.S_ISDIR(m):
                continue
            self.load_file(full, fragment=True, depth=depth)

    def load_stdin(self, stream=None):
        stream = stream or sys.stdin.buffer
        data = stream.read(self.max_size + 1)
        if len(data) > self.max_size:
            self.err("<stdin> is larger than the %d byte cap" % self.max_size)
            return
        self.add_data("<stdin>", data, False)

    def add_data(self, name, data, fragment):
        if b"\0" in data:
            self.err("%s contains NUL bytes; looks binary (skipped)" % name)
            return []
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
            self.add(name, 0, "low", "BAD-ENCODING", "file is not valid UTF-8; invalid bytes were replaced for analysis")
        return self.add_text(name, text, fragment)

    def check_file_stat(self, path, st):
        mode = statmod.S_IMODE(st.st_mode)
        if st.st_uid != 0:
            self.add(path, 0, "high", "FILE-OWNER", "owned by uid %d; sudoers files must be owned by root" % st.st_uid)
        elif st.st_gid != 0:
            self.add(path, 0, "low", "FILE-GROUP", "group is gid %d; sudo expects gid 0 by default" % st.st_gid)
        if mode & 0o022:
            self.add(path, 0, "high", "FILE-WRITABLE",
                     "mode %04o is writable by group or others; anyone who can write it can become root" % mode)
        elif mode != 0o440:
            extra = " and world-readable" if mode & 0o004 else ""
            self.add(path, 0, "medium", "FILE-MODE",
                     "mode is %04o%s; sudo expects 0440 and may refuse to use the file" % (mode, extra))

    def check_dir_stat(self, path, st):
        mode = statmod.S_IMODE(st.st_mode)
        if st.st_uid != 0:
            self.add(path, 0, "high", "DIR-OWNER", "directory owned by uid %d, not root" % st.st_uid)
        if mode & 0o022 and not mode & 0o1000:
            self.add(path, 0, "high", "DIR-WRITABLE",
                     "directory mode %04o lets group or others add or replace sudoers files" % mode)

    # -- statement parsing
    def add_text(self, name, text, fragment):
        if not fragment:
            self.has_main = True
        self.files.append(clean(name))
        lines = text.split("\n")
        if any(l.endswith("\r") for l in lines):
            self.add(name, 0, "low", "CRLF", "Windows (CRLF) line endings; sudo may reject lines ending in a carriage return")
            lines = [l.rstrip("\r") for l in lines]
        incs = []
        i = 0
        n = len(lines)
        while i < n:
            start = i + 1
            logical = lines[i]
            i += 1
            if CONTROL_RE.search(logical):
                self.add(name, start, "medium", "CONTROL-CHARS", "line contains control characters; review it with a hex viewer")
            if any(ord(c) > 127 for c in logical):
                self.add(name, start, "low", "NON-ASCII", "line contains non-ASCII characters (possible look-alike characters)")
            stripped = logical.strip()
            is_comment = stripped.startswith("#") and not INCLUDE_RE.match(stripped) and not re.match(r"#\d", stripped)
            if is_comment:
                if logical.endswith("\\"):
                    self.add(name, start, "low", "COMMENT-BACKSLASH",
                             "comment ends with a backslash; some sudo versions may treat the next line as part of it")
                continue
            continued = False
            while logical.endswith("\\") and len(logical) < MAX_LOGICAL:
                if i >= n:
                    self.add(name, start, "low", "TRAILING-BACKSLASH", "file ends with a line continuation backslash")
                    logical = logical[:-1]
                    break
                continued = True
                logical = logical[:-1] + lines[i]
                if CONTROL_RE.search(lines[i]):
                    self.add(name, i + 1, "medium", "CONTROL-CHARS", "line contains control characters")
                i += 1
            if continued:
                self.add(name, start, "low", "CONTINUATION",
                         "line continuation with backslash; the rule is split across lines and is easy to misread")
            if len(logical) > MAX_LINE:
                self.add(name, start, "medium", "LINE-TOO-LONG", "line longer than %d characters; not parsed" % MAX_LINE)
                continue
            s = logical.strip()
            if not s:
                continue
            m = INCLUDE_RE.match(s)
            if m:
                target = strip_comment(m.group(2)).strip().strip('"')
                kind = m.group(1)
                incs.append((kind, target, start))
                self.statements.append((name, start, "include", (kind, target)))
                self.check_include(name, start, kind, target)
                continue
            s = strip_comment(s).strip()
            if not s:
                continue
            q, depth, neg = balance(s)
            if q or depth != 0 or neg:
                self.add(name, start, "medium", "SYNTAX-ERROR",
                         "unbalanced %s; sudo refuses to load a file with syntax errors"
                         % ("quote" if q else "parentheses"))
                continue
            self.parse_statement(name, start, s)
        return incs

    def check_include(self, name, line, kind, target):
        self.add(name, line, "info", "INCLUDE",
                 "%s of %s%s" % (kind, clean(target), "" if self.follow else " (not followed; use --follow-includes)"))
        if target.startswith(TMP_PREFIXES) or target.startswith(RISKY_DIR_PREFIXES):
            self.add(name, line, "high", "INCLUDE-USER-WRITABLE",
                     "include path %s is in a location ordinary users can usually write to" % clean(target))
        if kind == "includedir":
            self.add(name, line, "info", "INCLUDEDIR-NOTE",
                     "files in an include directory with '.' in the name or ending in '~' are ignored by sudo")

    def parse_statement(self, name, line, s):
        m = ALIAS_DEF_RE.match(s)
        if m:
            kind = "Cmnd_Alias" if m.group(1) == "Cmd_Alias" else m.group(1)
            for d in split_top(m.group(2), ":"):
                if not d:
                    continue
                eq = find_top(d, "=")
                if eq < 0:
                    self.add(name, line, "medium", "SYNTAX-ERROR", "alias definition without '='")
                    continue
                an = d[:eq].strip()
                items = [x for x in split_top(d[eq + 1:], ",")]
                if not ALIAS_RE.match(an):
                    self.add(name, line, "medium", "BAD-ALIAS-NAME",
                             "alias name %s must start with an uppercase letter and use only A-Z, 0-9, _" % clean(an))
                    continue
                if any(x == "" for x in items):
                    self.add(name, line, "medium", "SYNTAX-ERROR", "empty element in alias %s (stray comma)" % an)
                    items = [x for x in items if x]
                if an in self.aliases[kind]:
                    self.add(name, line, "low", "ALIAS-REDEFINED",
                             "%s %s is defined more than once (first at %s)" % (kind, an, self.alias_where[(kind, an)]))
                    continue
                self.aliases[kind][an] = items
                self.alias_where[(kind, an)] = "%s:%d" % (clean(name), line)
                self.statements.append((name, line, "alias", (kind, an)))
            return
        m = DEFAULTS_RE.match(s)
        if m:
            scope = m.group(1) or ""
            entries = []
            for e in split_top(m.group(2), ","):
                if not e:
                    continue
                em = re.match(r"^(!)?\s*([A-Za-z_][A-Za-z_0-9]*)\s*(\+=|-=|\^=|=)?\s*(.*)$", e, re.S)
                if not em:
                    self.add(name, line, "medium", "SYNTAX-ERROR", "cannot parse Defaults entry %s" % clean(e, 80))
                    continue
                val = em.group(4).strip()
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1]
                entries.append((bool(em.group(1)), em.group(2), em.group(3) or "", val))
            self.statements.append((name, line, "defaults", (scope, entries)))
            return
        eq = find_top(s, "=")
        if eq < 0:
            self.add(name, line, "medium", "SYNTAX-ERROR", "cannot parse line (expected 'users hosts = commands'): %s" % clean(s, 80))
            return
        self.parse_spec(name, line, s)

    def parse_spec(self, name, line, s):
        segs = self.split_segments(s)
        first_users = None
        for idx, seg in enumerate(segs):
            eq = find_top(seg, "=")
            if eq < 0:
                self.add(name, line, "medium", "SYNTAX-ERROR", "missing '=' in user specification")
                continue
            left = re.sub(r"\s*,\s*", ",", seg[:eq].strip())
            if idx > 0 and first_users is not None:
                self.statements.append((name, line, "spec", (first_users, left, seg[eq + 1:].strip())))
                continue
            parts = left.rsplit(None, 1)
            if len(parts) != 2:
                self.add(name, line, "medium", "SYNTAX-ERROR", "expected 'users hosts = commands' before '='")
                continue
            users, hosts = parts
            first_users = users
            self.statements.append((name, line, "spec", (users, hosts, seg[eq + 1:].strip())))

    @staticmethod
    def split_segments(s):
        pieces, cur = [], []
        esc = q = False
        depth = 0
        prev = ""
        for ch in s:
            if esc:
                cur.append(ch)
                esc = False
                prev = ch
                continue
            if ch == "\\":
                esc = True
                cur.append(ch)
                prev = ch
                continue
            if ch == '"':
                q = not q
            elif not q:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth = max(0, depth - 1)
                elif ch == ":" and depth == 0 and prev in " \t":
                    pieces.append("".join(cur))
                    cur = []
                    prev = ch
                    continue
            cur.append(ch)
            prev = ch
        pieces.append("".join(cur))
        merged = [pieces[0]]
        for p in pieces[1:]:
            if find_top(p, "=") >= 0:
                merged.append(p)
            else:
                merged[-1] += ":" + p
        return merged

    # -- alias resolution
    def resolve(self, kinds, item, trail=(), neg=False, file="", line=0):
        item = item.strip()
        while item.startswith("!"):
            neg = not neg
            item = item[1:].strip()
        out = []
        if item and ALIAS_RE.match(item) and item != "ALL":
            found = None
            for k in kinds:
                if item in self.aliases[k]:
                    found = k
                    break
            if found is None:
                self.add(file, line, "low", "UNDEFINED-ALIAS", "%s is used but never defined" % item)
                out.append((neg, item, trail[-1] if trail else None))
                return out
            self.used[found].add(item)
            if item in trail:
                if item not in self._cycle_reported:
                    self._cycle_reported.add(item)
                    self.add(file, line, "medium", "ALIAS-CYCLE", "alias %s refers to itself" % item)
                return out
            for sub in self.aliases[found][item]:
                out.extend(self.resolve(kinds, sub, trail + (item,), neg, file, line))
            return out
        out.append((neg, item, trail[-1] if trail else None))
        return out

    def resolve_list(self, kinds, text, file, line):
        out = []
        for it in split_top(text, ","):
            if it:
                out.extend(self.resolve(kinds, it, (), False, file, line))
        return out

    # -- analysis
    def run(self):
        for (f, ln, kind, data) in self.statements:
            if kind == "spec":
                self.analyze_spec(f, ln, data)
            elif kind == "defaults":
                self.analyze_defaults(f, ln, data)
        # aliases defined but never referenced by anything analysed
        for (f, ln, kind, data) in self.statements:
            if kind == "alias":
                k, an = data
                if an not in self.used[k]:
                    self.add(f, ln, "info", "UNUSED-ALIAS", "%s %s is defined but never used" % (k, an))
        self.check_missing_defaults()

    def principal_info(self, users_res):
        out = []
        for neg, text, via in users_res:
            if neg or not text:
                continue
            if text == "ALL":
                out.append(("all", "ALL"))
            elif text.startswith("%"):
                g = text.lstrip("%:")
                out.append(("group", text))
                if g in ADMIN_GROUPS:
                    out[-1] = ("admin-group", text)
            elif text.startswith("+"):
                out.append(("netgroup", text))
            else:
                out.append(("user", text))
        return out

    def analyze_spec(self, f, ln, data):
        users, hosts, rhs = data
        users_res = self.resolve_list(("User_Alias",), users, f, ln)
        self.resolve_list(("Host_Alias",), hosts, f, ln)
        principals = [p for p in self.principal_info(users_res) if p[1] != "root"]
        who = ", ".join(p[1] for p in principals) or "(none)"
        runas = None
        tags = {"nopasswd": False, "noexec": False, "setenv": False}
        setenv_reported = False
        # the rhs can have several 'host = ...' segments after the first; only the first is here
        items = split_top(rhs, ",")
        for item in items:
            rest = item.strip()
            while True:
                if rest.startswith("("):
                    close = rest.find(")")
                    if close < 0:
                        break
                    runas = rest[1:close]
                    rest = rest[close + 1:].strip()
                    continue
                tm = TAG_RE.match(rest)
                if tm:
                    t = tm.group(1)
                    if t == "NOPASSWD":
                        tags["nopasswd"] = True
                    elif t == "PASSWD":
                        tags["nopasswd"] = False
                    elif t == "NOEXEC":
                        tags["noexec"] = True
                    elif t == "EXEC":
                        tags["noexec"] = False
                    elif t == "SETENV":
                        tags["setenv"] = True
                    elif t == "NOSETENV":
                        tags["setenv"] = False
                    rest = tm.group(2).strip()
                    continue
                break
            if not rest:
                self.add(f, ln, "medium", "SYNTAX-ERROR", "empty command in user specification (stray comma?)")
                continue
            if tags["setenv"] and not setenv_reported:
                setenv_reported = True
                self.add(f, ln, "medium", "SETENV-TAG",
                         "SETENV lets the user pass their own environment (LD_PRELOAD, PATH, ...) to the allowed command")
            cmds = self.resolve(("Cmnd_Alias",), rest, (), False, f, ln)
            for neg, text, via in cmds:
                self.analyze_command(f, ln, principals, who, runas, tags, neg, text, via)

    def runas_is_root_like(self, runas):
        if runas is None:
            return True
        users, groups = parse_runas(runas)
        if not users and not groups:
            return True
        res = []
        for u in users:
            res.extend(self.resolve(("Runas_Alias", "User_Alias"), u))
        names = [t for neg, t, v in res if not neg]
        return "ALL" in names or "root" in names or not names

    def analyze_command(self, f, ln, principals, who, runas, tags, neg, text, via):
        if not text:
            return
        shown = clean(text, 120) + (" (via alias %s)" % via if via else "")
        if neg:
            self.add(f, ln, "low", "NEGATED-CMD",
                     "negated command %s: deny-lists are easy to bypass (copy or rename the binary, use a symlink, "
                     "or call it through another allowed program)" % shown)
            return
        if text == "ALL":
            if not principals:
                return
            if self.runas_is_root_like(runas):
                for kind, p in principals:
                    if tags["nopasswd"]:
                        self.add(f, ln, "high", "NOPASSWD-ALL",
                                 "%s may run ALL commands without a password (passwordless root)" % clean(p))
                    elif kind == "all":
                        self.add(f, ln, "high", "FULL-ROOT-ALL-USERS",
                                 "every user may run ALL commands as root")
                    elif kind in ("group", "netgroup"):
                        self.add(f, ln, "medium", "FULL-ROOT-GROUP",
                                 "group %s may run ALL commands as root; confirm the membership is minimal" % clean(p))
                    elif kind == "user":
                        self.add(f, ln, "low", "FULL-ROOT-USER",
                                 "user %s may run ALL commands as root" % clean(p))
                    else:
                        self.add(f, ln, "info", "FULL-ROOT-ADMIN-GROUP",
                                 "admin group %s may run ALL commands (usual default, listed for completeness)" % clean(p))
            return
        t = DIGEST_RE.sub("", text.strip())
        toks = cmd_tokens(t)
        if not toks:
            return
        path = toks[0]
        args = toks[1:]
        base = os.path.basename(unescape(path).rstrip("/")) or unescape(path)
        glob_path = has_unescaped_glob(path)
        glob_args = any(has_unescaped_glob(a) for a in args)
        fixed_args = bool(args) and not glob_args and args != ['""']
        if path.startswith("sudoedit"):
            if glob_args:
                self.add(f, ln, "medium", "WILDCARD-ARGS",
                         "wildcard in sudoedit arguments in %s: '*' also matches '/', so '..' paths can reach other files" % shown)
            return
        if not path.startswith("/"):
            self.add(f, ln, "medium", "RELATIVE-CMD",
                     "command %s is not an absolute path; sudo matches it through the user's search path" % shown)
        if glob_path:
            sev = "high" if "*" in path else "medium"
            self.add(f, ln, sev, "WILDCARD-PATH",
                     "wildcard in the command path %s may match files an attacker can create or other programs" % shown)
        if path.endswith("/"):
            self.add(f, ln, "medium", "DIR-COMMANDS",
                     "%s allows every program in that directory; anything later added there becomes root-runnable" % shown)
        if glob_args:
            sev = "medium"
            if DANGEROUS.get(base.rstrip("0123456789.")) or DANGEROUS.get(base):
                sev = "high"
            self.add(f, ln, sev, "WILDCARD-ARGS",
                     "wildcard in arguments of %s: '*' matches any text including spaces, '/' and '..', so extra "
                     "options or other paths can be appended" % shown)
        for pref in RISKY_DIR_PREFIXES:
            if path.startswith(pref):
                sev = "high" if pref in TMP_PREFIXES else "medium"
                self.add(f, ln, sev, "CMD-IN-USER-LOCATION",
                         "command %s lives under %s, a location ordinary users can normally write to" % (shown, pref))
                break
        if self.use_stat and path.startswith("/") and not glob_path:
            self.check_path_writable(f, ln, unescape(path), shown)
        key = base if base in DANGEROUS else re.sub(r"[\d.]+$", "", base)
        if key in DANGEROUS and not path.endswith("/"):
            cat, sev, always, desc = DANGEROUS[key]
            if fixed_args and not always:
                sev = {"high": "medium", "medium": "low", "low": "info"}[sev]
            note = ""
            if tags["noexec"]:
                note = " NOEXEC is set, but it does not stop file writes and is not effective for every program."
            if tags["nopasswd"]:
                note += " It is also passwordless."
            self.add(f, ln, sev, "SHELL-ESCAPE-" + cat.upper(),
                     "%s (%s) %s.%s" % (base, shown, desc, note))

    def check_path_writable(self, f, ln, path, shown):
        parts = [p for p in path.split("/") if p]
        cur = ""
        issues = []
        worst = "low"
        for idx, p in enumerate(parts):
            cur += "/" + p
            try:
                st = os.stat(cur)
            except OSError:
                break
            mode = statmod.S_IMODE(st.st_mode)
            is_last = idx == len(parts) - 1
            kind = "file" if is_last else "directory"
            if mode & 0o002 and not (statmod.S_ISDIR(st.st_mode) and mode & 0o1000):
                issues.append("%s %s is world-writable" % (kind, cur))
                worst = "high"
            elif st.st_uid != 0:
                issues.append("%s %s is owned by uid %d, not root" % (kind, cur, st.st_uid))
                worst = "high"
            elif mode & 0o020 and st.st_gid != 0 and not (statmod.S_ISDIR(st.st_mode) and mode & 0o1000):
                issues.append("%s %s is group-writable by gid %d" % (kind, cur, st.st_gid))
                if worst != "high":
                    worst = "medium"
        if issues:
            self.add(f, ln, worst, "CMD-WRITABLE",
                     "command %s can be replaced by a non-root user: %s" % (shown, "; ".join(issues[:3])))

    def analyze_defaults(self, f, ln, data):
        scope, entries = data
        scope_txt = (" (scope %s)" % scope) if scope else ""
        for neg, name, op, val in entries:
            if name == "authenticate" and neg:
                self.add(f, ln, "high", "NO-AUTHENTICATE",
                         "!authenticate%s turns off password prompts: passwordless sudo" % scope_txt)
            elif name == "env_reset" and neg:
                self.add(f, ln, "high", "NO-ENV-RESET",
                         "!env_reset%s keeps the caller's whole environment, including LD_PRELOAD, PATH and BASH_ENV" % scope_txt)
            elif name == "use_pty" and neg:
                self.add(f, ln, "low", "USE-PTY-DISABLED",
                         "!use_pty%s: commands run without a pseudo-terminal of their own, which helps terminal-injection attacks" % scope_txt)
            elif name in ("env_keep", "env_check") and not neg and op in ("=", "+=", ""):
                for var in re.split(r"[\s,]+", val):
                    if not var:
                        continue
                    sev = None
                    if var in HIGH_ENV_EXACT or var.startswith("LD_") or var.startswith("BASH_FUNC"):
                        sev = "high"
                    elif var in MED_ENV_EXACT or var.startswith("GIT_") or var.startswith("PYTHON"):
                        sev = "medium"
                    elif var == "*":
                        sev = "high"
                    if sev:
                        self.add(f, ln, sev, "ENV-KEEP-RISK",
                                 "%s%s preserves %s from the caller; it can change what a root command loads or runs"
                                 % (name, scope_txt, clean(var, 60)))
            elif name == "setenv" and not neg:
                self.add(f, ln, "medium", "SETENV-DEFAULT",
                         "Defaults setenv%s lets users set environment variables for any command" % scope_txt)
            elif name == "timestamp_timeout":
                try:
                    v = float(val)
                    if v < 0:
                        self.add(f, ln, "medium", "TIMESTAMP-NEVER-EXPIRES",
                                 "timestamp_timeout is negative: the password never needs to be re-entered")
                    elif v > 30:
                        self.add(f, ln, "low", "TIMESTAMP-LONG",
                                 "timestamp_timeout=%s minutes is long (default is 5)" % clean(val, 20))
                except ValueError:
                    pass
            elif name in ("rootpw", "runaspw", "targetpw") and not neg:
                self.add(f, ln, "low", "PASSWORD-TARGET",
                         "%s%s asks for another account's password, which spreads a shared secret" % (name, scope_txt))
            elif name == "exempt_group" and not neg:
                self.add(f, ln, "medium", "EXEMPT-GROUP",
                         "exempt_group %s: members never see a password prompt" % clean(val, 60))
            elif name == "pwfeedback" and not neg:
                self.add(f, ln, "info", "PWFEEDBACK",
                         "pwfeedback shows asterisks while typing; old sudo versions had a buffer overflow with it (CVE-2019-18634); keep sudo patched")
            elif name == "secure_path" and not neg:
                comps = val.split(":")
                bad = [c for c in comps if c in ("", ".") or not c.startswith("/")]
                if bad:
                    self.add(f, ln, "high", "SECURE-PATH-RELATIVE",
                             "secure_path contains an empty or relative element (%s), which means the current directory" % clean(",".join(bad), 40))
            elif name == "visiblepw" and not neg:
                self.add(f, ln, "low", "VISIBLEPW", "visiblepw allows password prompts on terminals that echo input")

    def check_missing_defaults(self):
        mode = self.defaults_mode
        if mode == "no" or (mode == "auto" and not self.has_main):
            return
        glob = {}
        for (f, ln, kind, data) in self.statements:
            if kind == "defaults" and not data[0]:
                for neg, name, op, val in data[1]:
                    glob[name] = (neg, val)
        label = "(global)"
        if "use_pty" not in glob:
            self.add(label, 0, "low", "USE-PTY-MISSING",
                     "no 'Defaults use_pty'; without it a command can inject keystrokes into the user's terminal after sudo exits")
        if "logfile" not in glob and "syslog" not in glob:
            self.add(label, 0, "info", "LOGFILE-MISSING",
                     "no 'Defaults logfile' (sudo logs to syslog by default; a dedicated log file simplifies auditing)")
        if "secure_path" not in glob:
            self.add(label, 0, "medium", "SECURE-PATH-MISSING",
                     "no 'Defaults secure_path'; commands matched by name use the caller's PATH")


# ---------------------------------------------------------------- output

def build_report(aud, min_sev):
    fl = [x for x in aud.findings if SEV_RANK[x["severity"]] >= SEV_RANK[min_sev]]
    fl.sort(key=lambda x: (x["file"], x["line"], -SEV_RANK[x["severity"]], x["id"]))
    counts = {s: 0 for s in SEVERITIES}
    for x in fl:
        counts[x["severity"]] += 1
    return {"tool": "sudoers-audit", "version": __version__, "files": aud.files, "findings": fl,
            "summary": counts, "errors": aud.errors}


def render_text(rep):
    out = []
    for x in rep["findings"]:
        loc = x["file"] + (":%d" % x["line"] if x["line"] else "")
        out.append("%-6s %-24s %s  %s" % (x["severity"].upper(), x["id"], loc, x["message"]))
    for e in rep["errors"]:
        out.append("ERROR  %s" % e)
    s = rep["summary"]
    out.append("%d file(s) audited; %d finding(s): %d high, %d medium, %d low, %d info"
               % (len(rep["files"]), len(rep["findings"]), s["high"], s["medium"], s["low"], s["info"]))
    return "\n".join(out)


def build_parser():
    p = argparse.ArgumentParser(prog="sudoers-audit",
                                description="Lint sudoers files for risky rules. Read-only; never runs sudo or visudo.",
                                epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or input error.")
    p.add_argument("paths", nargs="*", help="sudoers files ('-' for stdin); default /etc/sudoers if readable and no --dir")
    p.add_argument("--dir", action="append", default=[], metavar="DIR", help="a sudoers.d style directory (repeatable)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--no-stat", action="store_true", help="skip file mode/owner and command path checks on this host")
    p.add_argument("--follow-includes", action="store_true", help="also audit files named by #include/#includedir")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low", help="lowest severity that gives exit code 1 (default low)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    p.add_argument("--defaults-check", choices=["auto", "yes", "no"], default="auto",
                   help="check for missing Defaults (auto: only when a main file, not just fragments, is given)")
    p.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE, help="max bytes read per file (default 1 MiB)")
    p.add_argument("--version", action="version", version="sudoers-audit " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.max_size < 1:
        print("sudoers-audit: --max-size must be positive", file=sys.stderr)
        return 2
    paths = list(args.paths)
    if not paths and not args.dir:
        if os.path.isfile("/etc/sudoers") and os.access("/etc/sudoers", os.R_OK):
            paths = ["/etc/sudoers"]
        else:
            print("sudoers-audit: no input and /etc/sudoers is not readable; pass a file path or --dir", file=sys.stderr)
            return 2
    aud = Auditor(use_stat=not args.no_stat, follow_includes=args.follow_includes,
                  max_size=args.max_size, defaults_mode=args.defaults_check)
    for p in paths:
        if p == "-":
            aud.load_stdin()
        else:
            aud.load_file(p)
    for d in args.dir:
        aud.load_dir(d)
    aud.run()
    rep = build_report(aud, args.min_severity)
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print(render_text(rep))
    thr = SEV_RANK[args.fail_on]
    if any(SEV_RANK[x["severity"]] >= thr for x in rep["findings"]):
        return 1
    if aud.errors:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
