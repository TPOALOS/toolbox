# mcpaudit

**Audit the MCP servers your AI tools are set up to run.** An MCP server is a program or URL your assistant trusts with tools: it can
read files, run commands and call APIs for you. Every line in an MCP config is a security decision, and these files are easy to
get wrong, copy from a README without reading, or commit with a token inside.

```
$ mcpaudit mcp.json
== mcp.json: 3 server(s)
HIGH   broad-access         files: the server is given /, which is your whole disk
         fix: give it only the project folder it needs
HIGH   secret-in-config     github: env 'GITHUB_TOKEN' holds what looks like a literal credential, so it is in a file you may back up or commit
         fix: reference an environment variable instead, e.g. "GITHUB_TOKEN": "${GITHUB_TOKEN}"
HIGH   plain-http-remote    notes: the remote server is reached over plain http, so tokens and tool traffic cross the network unencrypted
         fix: use https
MEDIUM npx-auto-install     github: `npx -y` downloads and runs the latest published package every time it starts, with no prompt
         fix: install the package once and pin its version (name@1.2.3), or vendor it
MEDIUM unpinned-package     github: package '@modelcontextprotocol/server-github' has no pinned version, so a compromised update runs with your permissions
         fix: pin the version after the package name
```

Offline and read-only: it **never starts a server and never contacts a URL**. Standard library only.

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ai/mcpaudit          # or copy mcpaudit.py
mcpaudit                       # looks in the usual places for AI coding agents, desktop AI apps, Cursor, Windsurf, VS Code
mcpaudit .mcp.json ~/.cursor/mcp.json
mcpaudit .mcp.json --json --min-severity MEDIUM
```

It understands the `mcpServers` shape (project `.mcp.json` files and the user-level config files of AI coding agents,
including their per-project entries, desktop AI apps, Cursor, Windsurf) and the `servers` shape used by VS Code. Stdio servers (`command`, `args`, `env`) and remote servers
(`type`, `url`, `headers`) are both covered; `${VAR}` references are recognised as the right way to keep secrets out of the file.

## What it flags

| Severity | Findings |
|---|---|
| HIGH | literal API keys, tokens or passwords in `env`, `headers`, arguments or the URL; plain `http://` or `ws://` remote servers; a shell as the server command with `-c`; `curl \| sh`; `sudo`; servers that can reach `/`, your home folder or `~/.ssh`, `~/.aws` and similar; `--privileged` containers and root or Docker-socket mounts; TLS verification switched off; `LD_PRELOAD`-style injection |
| MEDIUM | `npx -y` auto-install; packages with no pinned version (`npx`, `uvx`, `pipx`); a shell as the command; host-network containers; a `url` with no `type` (read as a local command, so it will not work); odd URL schemes |
| LOW / INFO | deprecated SSE transport, relative commands, duplicate names; remote servers configured without credentials |

Exit codes: `0` no MEDIUM or HIGH findings, `1` findings (or an unreadable config), `2` usage error.

## Limits

It judges what the config *says*, not what the server program *does*: a perfectly configured server can still be malicious, so
review where each package comes from. Server definitions in places it does not know about are not seen; pass those files by path.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [injectscan](https://github.com/TPOALOS/toolbox/tree/main/ai/injectscan) · [ctxpack](https://github.com/TPOALOS/toolbox/tree/main/ai/ctxpack) · [tokcount](https://github.com/TPOALOS/toolbox/tree/main/ai/tokcount) · [all tools](https://github.com/TPOALOS/toolbox)
