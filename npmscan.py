#!/usr/bin/env python3
"""npmscan: offline audit of package.json, package-lock.json and npm-shrinkwrap.json.

Looks for install-time scripts, dependencies from git/http/file sources,
non-registry or insecure lockfile URLs, missing or weak integrity hashes,
loose version ranges, typosquat-looking names, dangerous script content,
bin entries that shadow common commands and registry overrides.

It only reads JSON text. It never executes anything, never runs npm, never
uses the network and never reads node_modules beyond each package.json.

Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage or input error.
"""
import argparse
import json
import os
import re
import stat
import sys
import tempfile
from urllib.parse import unquote, urlsplit

__version__ = "1.0.0"

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
MANIFEST_MAX_BYTES = 256 * 1024
NPMRC_MAX_BYTES = 64 * 1024
DEFAULT_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
INSTALL_TIME = ("preinstall", "install", "postinstall")
LIFECYCLE = INSTALL_TIME + ("prepare",)
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
MAX_STR = 90

POPULAR = """
react react-dom react-router react-router-dom react-native redux react-redux redux-thunk next gatsby vue vuex vue-router nuxt
angular svelte preact jquery lodash underscore moment dayjs date-fns axios request request-promise node-fetch got superagent
express koa fastify hapi body-parser cors helmet morgan cookie-parser express-session passport jsonwebtoken bcrypt bcryptjs
mongoose mongodb mysql mysql2 pg sequelize typeorm knex redis ioredis sqlite3 webpack webpack-cli webpack-dev-server
rollup parcel vite esbuild babel-core babel-loader babel-preset-env typescript ts-node tslib eslint prettier tslint
jest mocha chai sinon karma jasmine supertest cypress puppeteer playwright selenium-webdriver nodemon pm2 dotenv
chalk colors debug winston bunyan pino log4js commander yargs minimist inquirer ora cli-table readline-sync
uuid nanoid shortid async bluebird rxjs q co glob rimraf mkdirp fs-extra del cross-env concurrently npm-run-all
gulp grunt browserify uglify-js terser cssnano postcss autoprefixer sass node-sass less stylus
semver ms qs validator joi yup ajv zod classnames prop-types immutable ramda
socket.io socket.io-client ws cheerio jsdom marked handlebars ejs pug mustache nunjucks
aws-sdk firebase firebase-admin stripe twilio nodemailer sendgrid mailgun-js
tailwindcss bootstrap font-awesome normalize.css styled-components emotion
core-js regenerator-runtime babel-polyfill whatwg-fetch isomorphic-fetch object-assign
inherits safe-buffer string-decoder readable-stream through2 event-stream duplexify
graphql apollo-server apollo-client graphql-tag
mime mime-types iconv-lite depd bytes ee-first etag fresh
lodash.merge lodash.get lodash.set lodash.debounce lodash.clonedeep
yarn npm pnpm lerna husky lint-staged nyc istanbul coveralls
electron electron-builder cordova ionic expo
three d3 chart.js leaflet moment-timezone numeral
openai langchain socket tar zlib archiver adm-zip unzipper multer formidable busboy
passport-local passport-jwt http-proxy http-proxy-middleware compression serve-static
""".split()
POPULAR_SET = set(POPULAR)
_NORM = {}
for _p in POPULAR:
    _NORM.setdefault(re.sub(r"[-_.]", "", _p), _p)

COMMON_COMMANDS = {
    "ls", "cat", "cp", "mv", "rm", "mkdir", "curl", "wget", "sudo", "su", "ssh", "scp", "sftp", "rsync", "git",
    "node", "npm", "npx", "yarn", "pnpm", "python", "python3", "pip", "pip3", "sh", "bash", "zsh", "grep", "sed",
    "awk", "find", "tar", "gzip", "make", "gcc", "cc", "docker", "kubectl", "brew", "apt", "apt-get", "env",
    "echo", "chmod", "chown", "kill", "ps", "top", "vim", "vi", "nano", "ping", "dig", "nc", "ncat", "openssl",
    "gpg", "code", "java", "go", "cargo", "ruby", "perl", "php", "tsc", "eslint", "prettier", "jest", "webpack",
}
# Names that are legitimately both popular and a command: not flagged as shadowing.
COMMAND_OK_SELF = {"yarn", "pnpm", "npm", "tsc", "eslint", "prettier", "jest", "webpack"}

SCRIPT_RULES = [
    # code, severity, regex, description
    ("pipe-to-shell", "high", re.compile(r"\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:node|python3?|perl|ruby)\b", re.I),
     "downloads and runs code in one step"),
    ("sensitive-path", "high", re.compile(r"~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.npmrc|\.aws\b|\.netrc|\.git-credentials|\.docker/config|/etc/(?:passwd|shadow)|keychain|\.kube/config", re.I),
     "touches credential or key files"),
    ("token-access", "high", re.compile(r"NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET|AWS_ACCESS_KEY|_authToken|SECRET_KEY|API_KEY", re.I),
     "references secret environment variables or tokens"),
    ("env-dump", "medium", re.compile(r"process\.env\b|\bprintenv\b|\benv\s*\||\bset\s*\|", re.I),
     "reads or dumps the environment"),
    ("eval-use", "medium", re.compile(r"\beval\b|new\s+Function\s*\(|\bFunction\s*\(", re.I), "uses eval or dynamic code construction"),
    ("base64-decode", "medium", re.compile(r"base64\s+(?:-d|--decode|-D)|\batob\s*\(|Buffer\.from\([^)]*['\"]base64['\"]|\bfromCharCode\b", re.I),
     "decodes embedded data (obfuscation pattern)"),
    ("inline-code", "medium", re.compile(r"\bnode\s+(?:-e|--eval)\b|\bpython3?\s+-c\b|\bperl\s+-e\b|powershell[^\n]*-(?:enc|encodedcommand|e)\b|\bwscript\b|\bcscript\b", re.I),
     "runs inline code from the command line"),
    ("download-in-script", "medium", re.compile(r"\b(?:curl|wget)\b[^\n]*https?://|\b(?:Invoke-WebRequest|iwr)\b|\bnc\s+-[a-z]*e\b|/dev/tcp/", re.I),
     "fetches from or connects to the network"),
    ("raw-ip-url", "medium", re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"), "contacts a raw IP address"),
]
SEV_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "info", "info": "info"}


class InputError(Exception):
    pass


def esc(s, limit=MAX_STR):
    out = []
    for ch in str(s):
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif o < 32 or o == 127 or 0x80 <= o < 0xa0 or o in (0x2028, 0x2029) or 0x202a <= o <= 0x202e or 0x2066 <= o <= 0x2069:
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o)
        else:
            out.append(ch)
    r = "".join(out)
    return r if len(r) <= limit else r[: limit - 3] + "..."


def redact(s, limit=MAX_STR):
    s = re.sub(r"(//)[^/@\s:]+:[^/@\s]*@", r"\1<redacted>@", str(s))
    s = re.sub(r"[A-Za-z0-9_\-+=]{32,}", "<redacted>", s)
    return esc(s, limit)


def osa(a, b):
    """Optimal string alignment distance (insert, delete, substitute, transpose)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


_TYPO_CACHE = {}


def typosquat(name):
    """Return (popular_name, reason) when `name` looks like a popular package, else None."""
    if name in _TYPO_CACHE:
        return _TYPO_CACHE[name]
    res = _typosquat(name)
    _TYPO_CACHE[name] = res
    return res


def _typosquat(name):
    n = name.lower()
    if n.startswith("@") or n in POPULAR_SET or len(n) < 4:
        return None
    norm = re.sub(r"[-_.]", "", n)
    if norm in _NORM and _NORM[norm] != n:
        return _NORM[norm], "same name apart from - _ . separators"
    for pre in ("node-", "js-", "npm-"):
        if n.startswith(pre) and n[len(pre):] in POPULAR_SET:
            return n[len(pre):], "popular name with a '%s' prefix" % pre
    for suf in (".js", "-js", "js", "-node", "-npm", "-lib", "-official", "-new", "2"):
        if n.endswith(suf) and n[: -len(suf)] in POPULAR_SET and len(n[: -len(suf)]) >= 4:
            return n[: -len(suf)], "popular name with a '%s' suffix" % suf
    if n.endswith("s") and n[:-1] in POPULAR_SET and len(n) > 5:
        return n[:-1], "popular name plus a trailing s"
    t = n.replace("rn", "m").replace("vv", "w")
    t = t.translate(str.maketrans("0135", "oles"))
    if t != n and t in POPULAR_SET:
        return t, "digit or letter-pair lookalike characters"
    if len(n) >= 5:
        for pop in POPULAR:
            if len(pop) >= 5 and abs(len(pop) - len(n)) <= 1 and osa(n, pop) == 1:
                return pop, "one character away from '%s'" % pop
    return None


# ---------------------------------------------------------------- specs

HEX40 = re.compile(r"#(?:semver:[^#]*|[0-9a-f]{40})$", re.I)
EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def classify_spec(spec):
    """Return (kind, detail). Kinds: pinned caret tilde range partial wildcard tag git url insecure-url file workspace alias other"""
    if not isinstance(spec, str):
        return "other", "not a string"
    s = spec.strip()
    if s in ("", "*", "x", "X", "latest", "next", "||") or re.fullmatch(r"[*xX](?:\.[*xX])*", s):
        return "wildcard", s or "empty"
    low = s.lower()
    if low.startswith("npm:"):
        return "alias", s[4:]
    if re.match(r"^(?:git\+[a-z]+://|git://|git@|github:|gitlab:|bitbucket:|gist:|git\+file:)", low):
        return "git", "pinned commit" if HEX40.search(s) else "no commit pin"
    if low.startswith("http://"):
        return "insecure-url", "http"
    if low.startswith("https://"):
        return "url", "https"
    if low.startswith(("file:", "link:", "portal:", "./", "../", "/", "~/", ".\\", "..\\")):
        return "file", s
    if low.startswith("workspace:"):
        return "workspace", s
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$", s) and not re.match(r"^[\d^~<>=v]", s):
        return "git", "pinned commit" if HEX40.search(s) else "no commit pin"
    if EXACT.match(s):
        return "pinned", ""
    if "||" in s:
        parts = [classify_spec(p)[0] for p in s.split("||") if p.strip()]
        for bad in ("wildcard", "range-open"):
            if bad in parts:
                return "range-open" if bad == "range-open" else "wildcard", s
        return "range", s
    if re.search(r"(?:^|\s)>=?\s*[\dv]", s) and "<" not in s and " - " not in s:
        return "range-open", s
    if s.startswith("^"):
        return "caret", s
    if s.startswith("~"):
        return "tilde", s
    if re.fullmatch(r"v?\d+(?:\.(?:\d+|[xX*]))?(?:\.[xX*])?", s) or re.search(r"[<>]|\s-\s", s):
        return "range", s
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", s):
        return "tag", s
    return "other", s


def host_of(url):
    try:
        u = urlsplit(url)
        return (u.scheme or "").lower(), (u.hostname or "").lower(), u
    except ValueError:
        return "", "", None


# ---------------------------------------------------------------- scanner

class Scanner:
    def __init__(self, opts):
        self.o = opts
        self.findings = []
        self.files = []
        self.suppressed = 0
        self.hosts = set(DEFAULT_HOSTS) | {h.lower() for h in opts.allow_host}
        self.allow_names = {n.lower() for n in opts.allow_name}
        self.pins = {k: 0 for k in ("pinned", "caret", "tilde", "range", "wildcard", "tag", "git", "url", "file", "workspace", "alias", "other")}
        self.unpinned = []
        self.stats = {"lock_packages": 0, "install_script_packages": 0, "node_modules_packages": 0}

    def add(self, sev, code, msg, file, package=None):
        if len(self.findings) >= self.o.max_findings:
            self.suppressed += 1
            return
        self.findings.append({"severity": sev, "code": code, "message": msg, "file": esc(file, 200),
                              "package": esc(package, 100) if package else None})

    # ---- file loading
    def load_json(self, path, cap, follow=True):
        try:
            lst = os.lstat(path)
        except OSError as e:
            raise InputError("cannot stat: %s" % (e.strerror or "error"))
        if stat.S_ISLNK(lst.st_mode) and not follow:
            raise InputError("symlink not followed")
        try:
            st = os.stat(path)
        except OSError as e:
            raise InputError("cannot stat: %s" % (e.strerror or "error"))
        if not stat.S_ISREG(st.st_mode):
            raise InputError("not a regular file")
        if st.st_size > cap:
            raise InputError("larger than size cap (%d bytes)" % cap)
        try:
            with open(path, "rb") as f:
                raw = f.read(cap + 1)
        except OSError as e:
            raise InputError("cannot read: %s" % (e.strerror or "error"))
        if len(raw) > cap:
            raise InputError("larger than size cap (%d bytes)" % cap)
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", "replace")
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            raise InputError("not valid JSON (or nested too deeply)")
        if not isinstance(data, dict):
            raise InputError("top-level JSON value is not an object")
        return data

    def scan_path(self, path, kind=None):
        base = os.path.basename(path).lower()
        k = kind or ("lock" if base in ("package-lock.json", "npm-shrinkwrap.json") else
                     "npmrc" if base == ".npmrc" else "package")
        entry = {"path": esc(path, 200), "kind": k, "error": None}
        self.files.append(entry)
        try:
            if k == "npmrc":
                self.scan_npmrc(path)
            elif k == "lock":
                self.scan_lock(path, self.load_json(path, self.o.max_bytes))
            else:
                self.scan_package(path, self.load_json(path, self.o.max_bytes), root=True)
        except InputError as e:
            entry["error"] = str(e)

    # ---- package.json
    def scan_scripts(self, scripts, path, pkg, root):
        if not isinstance(scripts, dict):
            return
        for name, body in scripts.items():
            if not isinstance(body, str):
                continue
            life = name in LIFECYCLE
            if name in INSTALL_TIME:
                sev = "low" if root else "medium"
                self.add(sev, "install-script", "%s script runs on install: %s" % (name, redact(body)), path, pkg)
            elif name == "prepare":
                self.add("info" if root else "low", "install-script", "prepare script runs on local install and for git dependencies: %s" % redact(body), path, pkg)
            for code, sev, rx, desc in SCRIPT_RULES:
                if rx.search(body):
                    s2 = sev if life else SEV_DOWN[sev]
                    where = "lifecycle" if life else "script"
                    self.add(s2, "script-" + code, "%s '%s' %s: %s" % (where, esc(name, 40), desc, redact(body)), path, pkg)

    def check_bins(self, bin_field, pkg_name, path, pkg, root):
        names = []
        if isinstance(bin_field, str):
            base = (pkg_name or "").split("/")[-1]
            if base:
                names.append(base)
        elif isinstance(bin_field, dict):
            names = [k for k in bin_field if isinstance(k, str)]
        for b in names[:200]:
            if b in COMMON_COMMANDS and not (pkg_name and b == pkg_name.split("/")[-1] and b in COMMAND_OK_SELF):
                self.add("low" if root else "medium", "bin-shadows-command",
                         "bin entry '%s' shadows a common command" % esc(b, 40), path, pkg)

    def check_registry_value(self, url, label, path, pkg=None):
        if not isinstance(url, str):
            return
        scheme, host, u = host_of(url)
        if scheme == "http":
            self.add("high", "registry-insecure", "%s uses plain http: %s" % (label, redact(url)), path, pkg)
        elif host and host not in self.hosts:
            self.add("medium", "registry-override", "%s points to non-default host %s" % (label, esc(host, 80)), path, pkg)
        elif not host:
            self.add("low", "registry-odd", "%s is not a valid URL" % label, path, pkg)

    def scan_package(self, path, data, root=True, pkg=None):
        name = data.get("name") if isinstance(data.get("name"), str) else None
        label = pkg or name
        self.scan_scripts(data.get("scripts"), path, label, root)
        if "bin" in data:
            self.check_bins(data["bin"], name, path, label, root)
        if not root:
            return
        # dependency specs
        for field in DEP_FIELDS + ("peerDependencies",):
            deps = data.get(field)
            if not isinstance(deps, dict):
                continue
            for dname, spec in list(deps.items())[:20000]:
                if not isinstance(dname, str):
                    continue
                kind, detail = classify_spec(spec)
                if kind == "range-open":
                    kind_key = "range"
                else:
                    kind_key = kind if kind in self.pins else ("url" if kind == "insecure-url" else "other")
                prod_like = field != "peerDependencies"
                if prod_like:
                    self.pins[kind_key] += 1
                    if kind != "pinned" and kind not in ("workspace",):
                        if len(self.unpinned) < 500:
                            self.unpinned.append("%s@%s" % (esc(dname, 60), esc(spec, 40)))
                self.check_dep(path, field, dname, spec, kind, detail, prod_like)
        for key in ("overrides", "resolutions", "pnpm"):
            self.scan_overrides(data.get(key), path, key, 0)
        pc = data.get("publishConfig")
        if isinstance(pc, dict):
            for k, v in pc.items():
                if "registry" in str(k).lower():
                    self.check_registry_value(v, "publishConfig.%s" % esc(k, 30), path, label)
        if "registry" in data:
            self.add("low", "registry-field", "non-standard top-level 'registry' field in package.json (npm ignores it)", path, label)
            self.check_registry_value(data["registry"], "registry field", path, label)
        if isinstance(data.get("config"), dict):
            for k, v in data["config"].items():
                if "registry" in str(k).lower():
                    self.check_registry_value(v, "config.%s" % esc(k, 30), path, label)

    def scan_overrides(self, val, path, trail, depth):
        if depth > 8:
            return
        if isinstance(val, dict):
            for k, v in list(val.items())[:5000]:
                self.scan_overrides(v, path, "%s.%s" % (trail, esc(k, 30)) if depth < 3 else trail, depth + 1)
        elif isinstance(val, str):
            kind, _ = classify_spec(val)
            if kind in ("git", "url", "insecure-url", "file"):
                self.add("high" if kind == "insecure-url" else "medium", "override-nonregistry",
                         "%s pins a non-registry source (%s): %s" % (esc(trail, 80), kind, redact(val)), path)

    def check_dep(self, path, field, dname, spec, kind, detail, prod_like):
        pkg = "%s@%s" % (esc(dname, 60), esc(spec, 40))
        if kind == "git":
            self.add("medium" if detail == "no commit pin" else "low", "git-dependency",
                     "%s entry comes from a git source (%s), not the registry" % (field, detail), path, pkg)
        elif kind == "url":
            self.add("medium", "url-dependency", "%s entry is a tarball URL: %s" % (field, redact(spec)), path, pkg)
        elif kind == "insecure-url":
            self.add("high", "insecure-url-dependency", "%s entry fetched over plain http: %s" % (field, redact(spec)), path, pkg)
        elif kind == "file":
            self.add("low", "file-dependency", "%s entry comes from a local path" % field, path, pkg)
        elif prod_like and kind == "wildcard":
            self.add("medium", "wildcard-range", "%s accepts any version (%s)" % (field, esc(detail, 30)), path, pkg)
        elif prod_like and kind == "range-open":
            self.add("medium", "open-range", "%s has an open upper bound (%s)" % (field, esc(detail, 40)), path, pkg)
        elif prod_like and kind == "tag":
            self.add("low", "dist-tag", "%s follows dist-tag '%s' (moves without a change here)" % (field, esc(detail, 30)), path, pkg)
        if prod_like and self.o.strict_pins and kind in ("caret", "tilde", "range", "partial"):
            self.add("low", "unpinned", "%s not pinned to an exact version" % field, path, pkg)
        target = dname
        if kind == "alias":
            m = re.match(r"^(@?[^@]+)", detail)
            target = m.group(1) if m else dname
        self.check_name(target, path, pkg)

    def check_name(self, name, path, pkg=None):
        if name.lower() in self.allow_names:
            return
        t = typosquat(name)
        if t:
            self.add("low", "typosquat-lookalike",
                     "name '%s' resembles popular package '%s' (%s). Heuristic only: verify the publisher and project" % (
                         esc(name, 60), t[0], t[1]), path, pkg or name)

    # ---- lockfile
    def scan_lock(self, path, data):
        ver = data.get("lockfileVersion")
        if ver is None:
            self.add("low", "lock-version-unknown", "no lockfileVersion field", path)
        elif ver not in (1, 2, 3):
            self.add("low", "lock-version-unknown", "unknown lockfileVersion %s" % esc(ver, 20), path)
        pk = data.get("packages")
        if isinstance(pk, dict):
            n = 0
            for key, e in pk.items():
                if key == "" or not isinstance(e, dict) or not isinstance(key, str):
                    continue
                n += 1
                if n > self.o.max_entries:
                    self.add("info", "lock-entry-cap", "stopped after %d lockfile entries" % self.o.max_entries, path)
                    break
                name = e.get("name") if isinstance(e.get("name"), str) else name_from_key(key)
                self.lock_entry(path, name, e, key.startswith("node_modules/") or "/node_modules/" in key)
        deps = data.get("dependencies")
        if isinstance(deps, dict) and not isinstance(pk, dict):
            self.scan_v1(path, deps)
            if ver == 1:
                self.add("info", "lock-v1-limits", "lockfileVersion 1 has no hasInstallScript or bin data; install-script checks are incomplete", path)
        if not isinstance(pk, dict) and not isinstance(deps, dict):
            self.add("info", "lock-empty", "lockfile has no packages or dependencies", path)

    def scan_v1(self, path, deps):
        stack = [(deps, 0)]
        n = 0
        while stack:
            d, depth = stack.pop()
            if depth > 100:
                self.add("low", "lock-too-deep", "dependency tree deeper than 100 levels truncated", path)
                continue
            for name, e in d.items():
                if not isinstance(e, dict) or not isinstance(name, str):
                    continue
                n += 1
                if n > self.o.max_entries:
                    self.add("info", "lock-entry-cap", "stopped after %d lockfile entries" % self.o.max_entries, path)
                    return
                self.lock_entry(path, name, e, True)
                sub = e.get("dependencies")
                if isinstance(sub, dict):
                    stack.append((sub, depth + 1))

    def lock_entry(self, path, name, e, in_nm):
        if e.get("link") is True:
            return
        self.stats["lock_packages"] += 1
        ver = e.get("version") if isinstance(e.get("version"), str) else ""
        pkg = "%s@%s" % (esc(name, 80), esc(ver, 40))
        dev = e.get("dev") is True
        if in_nm:
            self.check_name(name, path, pkg)
        if ver:
            kind, _ = classify_spec(ver)
            if kind in ("git", "url", "insecure-url", "file") and not isinstance(e.get("resolved"), str):
                self.add("medium" if kind != "insecure-url" else "high", "lock-nonregistry-version",
                         "lockfile version field is a %s source" % kind.replace("-", " "), path, pkg)
        res = e.get("resolved")
        integ = e.get("integrity")
        if isinstance(res, str):
            self.lock_resolved(path, name, ver, res, integ, pkg)
        if e.get("hasInstallScript") is True:
            self.stats["install_script_packages"] += 1
            self.add("low" if dev else "medium", "lock-install-script",
                     "package declares install scripts (hasInstallScript)%s" % (" [dev only]" if dev else ""), path, pkg)
        if "bin" in e:
            self.check_bins(e["bin"], name, path, pkg, root=False)

    def lock_resolved(self, path, name, ver, res, integ, pkg):
        scheme, host, u = host_of(res)
        if u is None:
            self.add("low", "lock-bad-resolved", "resolved value is not a parseable URL", path, pkg)
            return
        if u.password or (u.username and scheme in ("http", "https")):
            self.add("high", "lock-credentials-in-url", "resolved URL embeds credentials (host %s)" % esc(host, 80), path, pkg)
        if scheme.startswith("git") or scheme == "ssh":
            self.add("medium", "lock-git-resolved", "resolved from git host %s, not the registry; no registry integrity" % esc(host or "?", 80), path, pkg)
            return
        if scheme == "file":
            self.add("low", "lock-file-resolved", "resolved from a local file path", path, pkg)
            return
        if scheme not in ("http", "https"):
            self.add("low", "lock-bad-resolved", "resolved uses unusual scheme '%s'" % esc(scheme, 20), path, pkg)
            return
        if scheme == "http":
            self.add("high", "lock-insecure-resolved", "resolved over plain http from %s" % esc(host, 80), path, pkg)
        if host not in self.hosts:
            self.add("medium", "lock-foreign-host", "resolved from non-registry host %s" % esc(host or "?", 80), path, pkg)
        elif host == "registry.npmjs.org" and "/-/" in u.path:
            exp = unquote(u.path.lstrip("/").split("/-/")[0])
            if exp != name:
                self.add("medium", "lock-name-mismatch", "tarball URL path names '%s' but the entry is '%s'" % (esc(exp, 60), esc(name, 60)), path, pkg)
        self.check_integrity(path, integ, pkg)

    def check_integrity(self, path, integ, pkg):
        if not isinstance(integ, str) or not integ.strip():
            self.add("medium", "lock-no-integrity", "no integrity hash: tampered tarballs would not be detected", path, pkg)
            return
        algs = [t.split("-", 1)[0].lower() for t in integ.split() if "-" in t]
        if not algs:
            self.add("medium", "lock-bad-integrity", "integrity value is not in 'algo-base64' form", path, pkg)
        elif not any(a in ("sha256", "sha384", "sha512") for a in algs):
            self.add("medium", "lock-weak-integrity", "integrity uses only %s" % esc("/".join(algs), 30), path, pkg)

    # ---- .npmrc
    def scan_npmrc(self, path):
        try:
            st = os.stat(path)
        except OSError as e:
            raise InputError("cannot stat: %s" % (e.strerror or "error"))
        if not stat.S_ISREG(st.st_mode):
            raise InputError("not a regular file")
        with open(path, "rb") as f:
            raw = f.read(NPMRC_MAX_BYTES + 1)
        if len(raw) > NPMRC_MAX_BYTES:
            raise InputError("larger than size cap (%d bytes)" % NPMRC_MAX_BYTES)
        for text in raw.decode("utf-8", "replace").split("\n"):
            line = text.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            k, v = [x.strip() for x in line.split("=", 1)]
            kl = k.lower()
            if kl == "registry" or kl.endswith(":registry"):
                self.check_registry_value(v.strip("'\""), ".npmrc %s" % esc(k, 40), path)
            elif kl.endswith(("_authtoken", "_auth", "_password")) or kl in ("_authtoken", "_auth", "_password"):
                if v and not v.startswith("${"):
                    self.add("high", "npmrc-literal-secret", "%s holds a literal credential (value not shown); use an environment variable" % esc(k, 60), path)
            elif kl == "strict-ssl" and v.lower() == "false":
                self.add("high", "npmrc-no-tls-verify", "strict-ssl=false disables certificate verification", path)
            elif kl == "script-shell":
                self.add("medium", "npmrc-script-shell", "custom script-shell: %s" % redact(v), path)
            elif kl == "unsafe-perm" and v.lower() == "true":
                self.add("low", "npmrc-unsafe-perm", "unsafe-perm=true runs scripts without dropping privileges", path)

    # ---- directory mode
    def scan_dir(self, root):
        if not os.path.isdir(root):
            self.files.append({"path": esc(root, 200), "kind": "dir", "error": "not a directory"})
            return
        count = 0
        root = root.rstrip(os.sep) or os.sep
        for dp, dns, fns in os.walk(root, followlinks=False):
            depth = dp[len(root):].count(os.sep)
            if self.o.node_modules and "node_modules" in dns:
                self.scan_node_modules(os.path.join(dp, "node_modules"), 0)
            dns[:] = sorted(d for d in dns if d not in ("node_modules", ".git") and not os.path.islink(os.path.join(dp, d)))
            if depth >= self.o.max_depth:
                dns[:] = []
            for fn in sorted(fns):
                if fn not in ("package.json", "package-lock.json", "npm-shrinkwrap.json", ".npmrc"):
                    continue
                full = os.path.join(dp, fn)
                if os.path.islink(full):
                    self.add("info", "symlink-skipped", "symlinked manifest not followed in --dir mode", full)
                    continue
                count += 1
                if count > self.o.max_files:
                    self.add("info", "file-cap", "stopped after %d manifest files" % self.o.max_files, root)
                    return
                self.scan_path(full)

    def scan_node_modules(self, nm, depth):
        if depth > 4:
            return
        try:
            names = sorted(os.listdir(nm))
        except OSError:
            return
        for n in names:
            if self.stats["node_modules_packages"] >= self.o.max_files * 10:
                self.add("info", "file-cap", "node_modules package cap reached", nm)
                return
            if n.startswith("."):
                continue
            d = os.path.join(nm, n)
            if os.path.islink(d) or not os.path.isdir(d):
                continue
            if n.startswith("@"):
                try:
                    subs = sorted(os.listdir(d))
                except OSError:
                    continue
                cands = [(n + "/" + s, os.path.join(d, s)) for s in subs if not s.startswith(".")]
            else:
                cands = [(n, d)]
            for pname, pdir in cands:
                if os.path.islink(pdir) or not os.path.isdir(pdir):
                    continue
                self.stats["node_modules_packages"] += 1
                pj = os.path.join(pdir, "package.json")
                if not os.path.islink(pj):
                    try:
                        data = self.load_json(pj, MANIFEST_MAX_BYTES, follow=False)
                    except InputError:
                        data = None
                    if data is not None:
                        v = data.get("version") if isinstance(data.get("version"), str) else ""
                        self.check_name(pname, pj, "%s@%s" % (esc(pname, 60), esc(v, 30)))
                        self.scan_package(pj, data, root=False, pkg="%s@%s" % (esc(pname, 60), esc(v, 30)))
                nested = os.path.join(pdir, "node_modules")
                if os.path.isdir(nested) and not os.path.islink(nested):
                    self.scan_node_modules(nested, depth + 1)


def name_from_key(key):
    i = key.rfind("node_modules/")
    return key[i + len("node_modules/"):] if i >= 0 else key


# ---------------------------------------------------------------- output

def render_text(sc, report):
    out = ["npmscan %s (offline; nothing was executed)" % __version__]
    for f in sc.files:
        out.append("FILE %s [%s]%s" % (f["path"], f["kind"], (": ERROR " + f["error"]) if f["error"] else ""))
    out.append("")
    for f in report["findings"]:
        pk = " %s" % f["package"] if f["package"] else ""
        out.append("%-8s %-24s %s%s: %s" % (f["severity"].upper(), f["code"], "/".join(f["file"].replace("\\","/").split("/")[-2:]), (" [" + pk.strip() + "]") if pk else "", f["message"]))
    p = report["pins"]
    out.append("")
    total = sum(p.values())
    if total:
        out.append("Pins: %d dependencies: %s" % (total, ", ".join("%d %s" % (v, k) for k, v in p.items() if v)))
    s = report["summary"]
    if sc.stats["lock_packages"]:
        out.append("Lockfile: %d packages, %d with install scripts" % (sc.stats["lock_packages"], sc.stats["install_script_packages"]))
    if sc.stats["node_modules_packages"]:
        out.append("node_modules: %d package.json files read (scripts and bin only)" % sc.stats["node_modules_packages"])
    out.append("Summary: %d findings (%s)%s" % (
        s["total_findings"], ", ".join("%d %s" % (s["counts"][k], k) for k in ("critical", "high", "medium", "low", "info") if s["counts"][k]) or "none",
        (", %d more suppressed by --max-findings" % sc.suppressed) if sc.suppressed else ""))
    return "\n".join(out)


def atomic_write(path, text):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".npmscan-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def build_parser():
    p = argparse.ArgumentParser(prog="npmscan", description="Offline audit of package.json, package-lock.json and npm-shrinkwrap.json.")
    p.add_argument("files", nargs="*", help="package.json, package-lock.json, npm-shrinkwrap.json or .npmrc files")
    p.add_argument("--dir", action="append", default=[], metavar="DIR", help="walk a project and audit its manifest files (repeatable)")
    p.add_argument("--node-modules", action="store_true", help="with --dir: also read each installed package.json under node_modules (scripts and bin only)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=list(SEV_ORDER), default="low", help="lowest severity that yields exit 1 (default low)")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST", help="additional trusted registry host (repeatable)")
    p.add_argument("--allow-name", action="append", default=[], metavar="NAME", help="package name to exempt from typosquat checks (repeatable)")
    p.add_argument("--strict-pins", action="store_true", help="report every dependency not pinned to an exact version")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    p.add_argument("--max-depth", type=int, default=6)
    p.add_argument("--max-files", type=int, default=2000)
    p.add_argument("--max-entries", type=int, default=300000)
    p.add_argument("--max-findings", type=int, default=5000)
    p.add_argument("--output", metavar="FILE", help="write report to FILE atomically")
    p.add_argument("--version", action="version", version="npmscan " + __version__)
    return p


def main(argv=None):
    try:
        o = build_parser().parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    if not o.files and not o.dir:
        sys.stderr.write("npmscan: give files or --dir DIR\n")
        return 2
    if min(o.max_bytes, o.max_depth, o.max_files, o.max_entries, o.max_findings) < 1:
        sys.stderr.write("npmscan: limits must be >= 1\n")
        return 2
    sc = Scanner(o)
    for f in o.files:
        if os.path.isdir(f):
            sc.files.append({"path": esc(f, 200), "kind": "dir", "error": "is a directory; use --dir"})
            continue
        sc.scan_path(f)
    for d in o.dir:
        sc.scan_dir(d)
    errors = [{"file": f["path"], "error": f["error"]} for f in sc.files if f["error"]]
    counts = {k: 0 for k in SEV_ORDER}
    for f in sc.findings:
        counts[f["severity"]] += 1
    fl = sorted(sc.findings, key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["code"]))
    report = {
        "tool": "npmscan", "version": __version__, "files": sc.files, "findings": fl, "errors": errors,
        "pins": sc.pins, "unpinned": sc.unpinned,
        "stats": sc.stats,
        "summary": {"counts": counts, "total_findings": len(sc.findings), "suppressed": sc.suppressed},
    }
    text = json.dumps(report, indent=2) if o.json else render_text(sc, report)
    try:
        if o.output:
            atomic_write(o.output, text + "\n")
        else:
            sys.stdout.write(text + "\n")
    except OSError as e:
        sys.stderr.write("npmscan: cannot write output: %s\n" % (e.strerror or "error"))
        return 2
    if errors:
        for e in errors:
            sys.stderr.write("npmscan: %s: %s\n" % (e["file"], e["error"]))
        return 2
    thr = SEV_ORDER[o.fail_on]
    return 1 if any(SEV_ORDER[f["severity"]] >= thr for f in sc.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
