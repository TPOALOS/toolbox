#!/usr/bin/env python3
"""mcpaudit - audit the MCP servers your AI tools are configured to run.

An MCP server is a program or a URL your AI assistant trusts with tools: it can read files, run commands and call APIs
on your behalf. A config line is therefore a security decision. mcpaudit reads MCP configuration files (Claude Code's
.mcp.json and ~/.claude.json, Claude Desktop's claude_desktop_config.json, Cursor, VS Code and similar that use the
`mcpServers` shape) and flags what is risky: API keys written into the file, unpinned `npx -y` downloads, shells and
`curl | sh` as the server command, plain-http remotes, servers that can see your whole home folder or disk, and
mistakes that stop a server from working. Offline and read-only; it never starts a server or contacts a URL.
Standard library only. Exit codes: 0 = no MEDIUM/HIGH findings, 1 = findings, 2 = usage error.
"""
import argparse
import json
import os
import re
import sys
import urllib.parse

__version__ = "1.0.0"

SEV = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SECRET_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth|bearer|cookie|session)")
SECRET_VALUE = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b|\bsk-(?:ant-)?(?:proj-)?[A-Za-z0-9_-]{20,}\b|"
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\b[sr]k_live_[0-9a-zA-Z]{24,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|"
    r"\bnpm_[A-Za-z0-9]{36}\b|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")
ENV_REFERENCE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}$|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$|^\$\(.*\)$")
PLACEHOLDER = re.compile(r"(?i)^(your[-_ ].*|<.*>|xxx+|changeme|example.*|todo|\*+|replace.?me|\.\.\.)$")
SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
RUNNERS = {"npx", "npx.cmd", "bunx", "pnpx", "uvx", "pipx", "yarn", "pnpm", "deno", "docker", "podman"}
DANGEROUS_ROOTS = {"/", "~", "$HOME", "${HOME}", "/Users", "/home", "/etc", "/var", "/root", "C:\\", "C:/", "%USERPROFILE%", "/System", "/Library"}
SENSITIVE_DIRS = ("/.ssh", "/.aws", "/.gnupg", "/.config/gcloud", "/.kube", "/.docker", "/.netrc", "/.password-store")
FS_SERVER = re.compile(r"(?i)(server-filesystem|filesystem)")
VERSION_PIN = re.compile(r"@(\d+\.\d+(\.\d+)?([-+.][\w.]+)?|[0-9a-f]{7,40})$")
KNOWN_CONFIGS = (
    ("~/.claude.json", "Claude Code (user and local scope)"),
    ("~/Library/Application Support/Claude/claude_desktop_config.json", "Claude Desktop (macOS)"),
    ("~/.config/Claude/claude_desktop_config.json", "Claude Desktop (Linux)"),
    ("~/.cursor/mcp.json", "Cursor"),
    ("~/.codeium/windsurf/mcp_config.json", "Windsurf"),
    ("~/.gemini/settings.json", "Gemini CLI"),
    ("./.mcp.json", "project .mcp.json"),
    ("./.cursor/mcp.json", "Cursor (project)"),
    ("./.vscode/mcp.json", "VS Code (project)"),
)


def find_servers(data):
    """All server definitions in a parsed config: [(label, scope, name, definition)]."""
    out = []
    if not isinstance(data, dict):
        return out

    def take(block, scope):
        if isinstance(block, dict):
            for name, definition in block.items():
                out.append((scope, name, definition))

    take(data.get("mcpServers"), "global")
    take(data.get("servers"), "global")  # VS Code uses "servers"
    projects = data.get("projects")
    if isinstance(projects, dict):  # ~/.claude.json keeps per-project servers here
        for path, proj in projects.items():
            if isinstance(proj, dict):
                take(proj.get("mcpServers"), "project " + str(path))
    return out


EMBEDDED_REFERENCE = re.compile(r"\$\{[A-Za-z_][^}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\$\(")


def is_reference(value):
    """Is the value (or a part of it, like `Bearer ${TOKEN}`) a reference to an environment variable or command?"""
    value = value.strip()
    return bool(ENV_REFERENCE.match(value) or EMBEDDED_REFERENCE.search(value))


def audit_server(name, d):
    """Findings for one server definition: list of (severity, rule, message, fix)."""
    f = []
    add = lambda sev, rule, msg, fix="": f.append((sev, rule, msg, fix))
    if not isinstance(d, dict):
        add("MEDIUM", "bad-definition", "the definition is not an object", "use {\"command\": ..., \"args\": [...]} or {\"type\": \"http\", \"url\": ...}")
        return f
    typ = d.get("type") if isinstance(d.get("type"), str) else None
    command, url = d.get("command"), d.get("url")
    for label, value in (("command", command), ("url", url)):
        if value is not None and not isinstance(value, str):
            add("MEDIUM", "bad-value", "%s should be text but is %s" % (label, type(value).__name__), "use a string")
    command = command if isinstance(command, str) else None
    url = url if isinstance(url, str) else None
    args = d.get("args") if isinstance(d.get("args"), list) else []
    args = [str(a) for a in args]
    env = d.get("env") if isinstance(d.get("env"), dict) else {}
    headers = d.get("headers") if isinstance(d.get("headers"), dict) else {}

    if url and not command and typ in (None, "stdio"):
        add("MEDIUM", "url-without-type", "a url is set but no remote type, so it is read as a local command server and will not work",
            'add "type": "http" (or "sse")')
    if not command and not url:
        add("MEDIUM", "no-command-or-url", "the server has neither a command nor a url", "set one of them")
    if command and url:
        add("LOW", "command-and-url", "both command and url are set; only one is used")

    # ---- secrets in the file
    for where, mapping in (("env", env), ("headers", headers)):
        for key, value in mapping.items():
            value = str(value)
            if not value.strip() or PLACEHOLDER.match(value.strip()):
                continue
            literal = SECRET_VALUE.search(value) or (not is_reference(value) and SECRET_NAME.search(str(key)) and len(value.strip()) >= 8
                                                     and not value.lower().startswith(("http://", "https://")))
            if literal:
                add("HIGH", "secret-in-config", "%s %r holds what looks like a literal credential, so it is in a file you may back up or commit" % (where, key),
                    "reference an environment variable instead, e.g. \"%s\": \"${%s}\"" % (key, re.sub(r"\W+", "_", str(key)).upper()))
    for a in args:
        if SECRET_VALUE.search(a) or re.match(r"(?i)^--?(token|api[-_]?key|password|secret|auth)[=:].{6,}", a):
            add("HIGH", "secret-in-args", "a command argument looks like a literal credential (visible to every process on the machine)",
                "pass it through env and an environment variable reference")
    if url:
        parts = urllib.parse.urlsplit(url)
        if parts.password or "@" in parts.netloc:
            add("HIGH", "credentials-in-url", "the url contains a user name or password", "move the credential into a header that references an environment variable")
        if re.search(r"(?i)[?&](token|key|api[_-]?key|access_token|auth)=[^&$]{6,}", url) and "${" not in url:
            add("HIGH", "credentials-in-url", "the url carries a token in its query string", "send it in an Authorization header instead")
        host = (parts.hostname or "").lower()
        local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
        if parts.scheme == "http" and not local:
            add("HIGH", "plain-http-remote", "the remote server is reached over plain http, so tokens and tool traffic cross the network unencrypted",
                "use https")
        elif parts.scheme in ("ws",) and not local:
            add("HIGH", "plain-http-remote", "the remote server is reached over an unencrypted websocket", "use wss")
        elif parts.scheme not in ("http", "https", "ws", "wss"):
            add("MEDIUM", "odd-url-scheme", "unexpected url scheme %r" % parts.scheme)
        if typ == "sse":
            add("LOW", "deprecated-sse", "SSE transport is deprecated in favour of http", 'use "type": "http" where the server supports it')
        for key, value in headers.items():
            if str(key).lower() == "authorization" and re.match(r"(?i)^(bearer|basic)\s+\S{6,}", str(value)) and not is_reference(str(value)):
                add("HIGH", "secret-in-config", "the Authorization header holds a literal credential", "use \"Bearer ${TOKEN_NAME}\"")
        if not headers and not local and parts.scheme in ("http", "https"):
            add("INFO", "remote-no-auth", "no headers are configured, so this remote server is used without credentials from this file")

    # ---- how the local command runs
    if command:
        cmd = str(command)
        base = os.path.basename(cmd.replace("\\", "/")).lower()
        joined = " ".join([cmd] + args)
        if base in SHELLS:
            add("HIGH" if any(a in ("-c", "/c", "-Command", "-command", "-EncodedCommand") for a in args) else "MEDIUM", "shell-command",
                "the server is started through a shell (%s), which turns every argument into something a shell interprets" % base,
                "run the server program directly: command = the executable, args = its arguments")
        if re.search(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", joined):
            add("HIGH", "pipe-to-shell", "the server downloads and runs a script in one step", "install a pinned, verified version once and run that")
        if base in ("npx", "npx.cmd", "bunx", "pnpx") or (base in ("yarn", "pnpm") and "dlx" in args):
            pkgs = [a for a in args if not a.startswith("-")]
            if "-y" in args or "--yes" in args:
                add("MEDIUM", "npx-auto-install", "`npx -y` downloads and runs the latest published package every time it starts, with no prompt",
                    "install the package once and pin its version (name@1.2.3), or vendor it")
            if pkgs and not VERSION_PIN.search(pkgs[0]):
                add("MEDIUM", "unpinned-package", "package %r has no pinned version, so a compromised update runs with your permissions" % pkgs[0],
                    "pin it: %s@<version>" % pkgs[0].split("@")[0] if pkgs[0].startswith("@") is False else "pin the version after the package name")
        elif base in ("uvx", "pipx"):
            pkgs = [a for a in args if not a.startswith("-")]
            if pkgs and not re.search(r"(==|@)\d", pkgs[0]):
                add("MEDIUM", "unpinned-package", "package %r has no pinned version" % pkgs[0], "pin it, e.g. %s==1.2.3" % re.split(r"[=@]", pkgs[0])[0])
        elif base in ("docker", "podman") and args[:1] == ["run"]:
            if any(a == "--privileged" for a in args):
                add("HIGH", "container-privileged", "the container runs with --privileged (full access to the host)", "remove --privileged")
            if any(a in ("--network=host", "--net=host") for a in args) or ("--network" in args and "host" in args):
                add("MEDIUM", "container-host-network", "the container shares the host network", "use a bridge network and publish only needed ports")
            for i, a in enumerate(args):
                vol = args[i + 1] if a in ("-v", "--volume") and i + 1 < len(args) else (a.split("=", 1)[1] if a.startswith("--volume=") else None)
                if vol and (vol.split(":")[0].rstrip("/") in ("", "~", "$HOME") or "docker.sock" in vol):
                    add("HIGH", "container-broad-mount", "the container gets %s mounted" % vol.split(":")[0], "mount only the folder it needs, read-only if possible")
        elif cmd.startswith(("./", "../")):
            add("LOW", "relative-command", "the command %r is resolved from whatever folder the tool starts in" % cmd, "use an absolute path")
        if re.search(r"(?i)\bsudo\b", joined):
            add("HIGH", "runs-as-root", "the server is started with sudo", "run it as your normal user")

    # ---- what the server can see
    paths = [a for a in args if a.startswith(("/", "~", "$HOME", "${HOME}")) or re.match(r"^[A-Za-z]:[\\/]", a) or a in ("%USERPROFILE%",)]
    fs_like = bool(FS_SERVER.search(" ".join([str(command or "")] + args)))
    for p in paths:
        stripped = p.rstrip("/\\") or p
        if stripped in DANGEROUS_ROOTS or p in DANGEROUS_ROOTS:
            add("HIGH" if fs_like else "MEDIUM", "broad-access", "the server is given %s, which is your %s" % (
                p, "whole disk" if p in ("/", "C:\\", "C:/") else "home folder or a system folder"), "give it only the project folder it needs")
        elif any(s in p for s in SENSITIVE_DIRS):
            add("HIGH", "sensitive-path", "the server can reach %s, which holds credentials" % p, "remove that path")
    if re.search(r"\.\./", " ".join(args)) and fs_like:
        add("LOW", "parent-path", "a path with .. widens what the server can reach", "use an absolute path to the exact folder")
    for key, value in env.items():
        k, v = str(key).upper(), str(value).strip().lower()
        if (k == "NODE_TLS_REJECT_UNAUTHORIZED" and v == "0") or (k == "PYTHONHTTPSVERIFY" and v == "0") or \
                (k == "GIT_SSL_NO_VERIFY" and v in ("1", "true")):
            add("HIGH", "tls-disabled", "TLS certificate verification is switched off for this server", "remove %s" % key)
        if k in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"):
            add("HIGH", "library-injection", "%s injects a library into the server process" % key, "remove it")
    if d.get("disabled") is True:
        f[:] = [x for x in f if x[0] == "HIGH"] + [("INFO", "disabled", "the server is disabled; only HIGH findings are shown", "")]
    seen, unique = set(), []
    for item in f:
        if (item[1], item[2]) not in seen:
            seen.add((item[1], item[2]))
            unique.append(item)
    return unique


def audit_config(text, label=""):
    """-> (servers_found, [{"server","scope","severity","rule","message","fix"}], error)"""
    try:
        data = json.loads(text)
    except ValueError as exc:
        return 0, [], "not valid JSON: %s" % exc
    servers = find_servers(data)
    findings = []
    for scope, name, definition in servers:
        for sev, rule, msg, fix in audit_server(name, definition):
            findings.append({"server": name, "scope": scope, "severity": sev, "rule": rule, "message": msg, "fix": fix})
    names = {}
    for scope, name, _ in servers:
        names.setdefault(name, []).append(scope)
    for name, scopes in names.items():
        if len(scopes) > 1 and len(set(scopes)) < len(scopes):
            findings.append({"server": name, "scope": scopes[0], "severity": "LOW", "rule": "duplicate-name",
                             "message": "the server name is defined more than once in the same scope", "fix": "keep one definition"})
    findings.sort(key=lambda x: (SEV[x["severity"]], x["server"], x["rule"]))
    return len(servers), findings, None


def default_files():
    out = []
    for pattern, label in KNOWN_CONFIGS:
        path = os.path.abspath(os.path.expanduser(pattern))
        if os.path.isfile(path) and path not in [p for p, _ in out]:
            out.append((path, label))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Audit MCP server configuration files (offline, read-only).")
    ap.add_argument("files", nargs="*", help="config files (default: the usual places for Claude, Cursor, Windsurf, VS Code)")
    ap.add_argument("--min-severity", choices=("INFO", "LOW", "MEDIUM", "HIGH"), default="LOW")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    files = [(f, "") for f in args.files] if args.files else default_files()
    if not files:
        print("mcpaudit: no MCP config files found in the usual places; pass a file path", file=sys.stderr)
        return 2
    shown = SEV[args.min_severity]
    report, bad = [], False
    for path, label in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(5_000_000)
        except OSError as exc:
            print("mcpaudit: %s: %s" % (path, exc.strerror or exc), file=sys.stderr)
            return 2
        count, findings, error = audit_config(text, label)
        report.append({"file": path, "label": label, "servers": count, "error": error,
                       "findings": [f for f in findings if SEV[f["severity"]] <= shown]})
        bad = bad or bool(error) or any(f["severity"] in ("HIGH", "MEDIUM") for f in findings)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report:
            print("== %s%s: %d server(s)" % (r["file"], " (%s)" % r["label"] if r["label"] else "", r["servers"]))
            if r["error"]:
                print("   ERROR: %s" % r["error"])
            for f in r["findings"]:
                scope = "" if f["scope"] == "global" else " [%s]" % f["scope"]
                print("%-6s %-20s %s%s: %s%s" % (f["severity"], f["rule"], f["server"], scope, f["message"],
                                                "\n         fix: " + f["fix"] if f["fix"] else ""))
            if not r["findings"] and not r["error"]:
                print("   nothing to report")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
