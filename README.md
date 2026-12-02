# toolbox

[![tests](https://github.com/TPOALOS/toolbox/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/toolbox/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**67 small command-line tools in one place.** Pure Python, no dependencies, defensive and read-only by default.
Each tool lives in its own folder with its own README, tests and licence.

## Use a tool

```bash
pip install "git+https://github.com/TPOALOS/toolbox#subdirectory=<folder>/<tool>"
```

`ctfhost`, `pcaplens`, `portlens` and the tools under `archive/` have no installer: run those from a clone.

For any tool you can also clone the repository and run it from its folder:

```bash
git clone https://github.com/TPOALOS/toolbox
```

The six main projects have their own repositories: [huntrange](https://github.com/TPOALOS/huntrange), [hostguard](https://github.com/TPOALOS/hostguard), [detectlite](https://github.com/TPOALOS/detectlite), [backtestlint](https://github.com/TPOALOS/backtestlint), [riskmetrics](https://github.com/TPOALOS/riskmetrics), [edgelab](https://github.com/TPOALOS/edgelab).

## Bigger tools

| Tool | What it does |
|---|---|
| [**ctfhost**](apps/ctfhost) | Dependency-free platform for hosting your own CTF: scrypt auth, CSRF, dynamic scoring, first blood, scoreboard |
| [**pcaplens**](apps/pcaplens) | Pure-Python pcap/pcapng analyzer: TCP reassembly, scan/beacon/DNS-tunnel/credential detectors, CTF stream tools |
| [**pocketledger**](apps/pocketledger) | Private, local, dependency-free personal finance ledger: bank CSV import, budgets, subscription detection, net worth, loans, HTML reports |
| [**portlens**](apps/portlens) | Defensive attack-surface scanner (nmap-style): scope guard, rate caps, banner/TLS checks, policy and scan diff |

## AI assistants and agents

| Tool | What it does |
|---|---|
| [**cmdguard**](ai/cmdguard) | Allow, ask or deny shell commands proposed by an AI agent: a safety net and PreToolUse hook for coding agents, never runs the command |
| [**ctxpack**](ai/ctxpack) | Pack a project into one prompt-ready file for an AI assistant: respects .gitignore, leaves out secrets, redacts tokens, strips invisible Unicode |
| [**injectscan**](ai/injectscan) | Find hidden instructions aimed at AI assistants: invisible Unicode (decoded), hidden HTML, comments, padded text, encoded payloads |
| [**mcpaudit**](ai/mcpaudit) | Audit MCP server configs for risky settings: literal secrets, unpinned npx downloads, shells, plain-http remotes, broad file access |
| [**tokcount**](ai/tokcount) | Estimate tokens, context-window fit and cost for prompts, files and folders, offline; you supply model sizes and prices |

## Things that quietly break, until they cost you

| Tool | What it does |
|---|---|
| [**backupcheck**](ops/backupcheck) | Check that your backups exist, are fresh, plausible and readable: age, size drop, archive and checksum verification |
| [**certwatch**](ops/certwatch) | TLS certificate expiry checker for your own hosts, cron-friendly |
| [**cronnext**](ops/cronnext) | Validate and explain cron expressions and list next run times, no dependencies |
| [**diskwatch**](ops/diskwatch) | Warn before a disk is full: space and inode levels, days-until-full forecast, biggest items |
| [**dupefind**](ops/dupefind) | Find duplicate files by content and see the reclaimable space. Report only, deletes nothing |
| [**expirywatch**](ops/expirywatch) | Never miss an expiry date: passports, domains, certificates, insurance in one plain text file with warnings |
| [**jobwatch**](ops/jobwatch) | Notice when a cron job silently stops running: wrap the command, check later. Timeouts and overlap protection, no server |

## Privacy and leaks

| Tool | What it does |
|---|---|
| [**envdrift**](privacy/envdrift) | Detect drift between .env.example and .env files without ever printing values |
| [**exifstrip**](privacy/exifstrip) | See and remove hidden photo metadata (GPS, camera serial, owner) from JPEG and PNG files; keeps colour profile and rotation |
| [**githook-guard**](privacy/githook-guard) | One-command pre-commit hook that blocks secrets, .env and key files, oversized files and personal e-mail commits |
| [**gitidentity-audit**](privacy/gitidentity-audit) | Find personal e-mail addresses leaked in git history across repos (read-only, stdlib-only Python) |
| [**logscrub**](privacy/logscrub) | Redact secrets, emails, IPs and tokens from logs before sharing them |
| [**pwhash-audit**](privacy/pwhash-audit) | Audit shadow, htpasswd and user:hash files for weak schemes, empty passwords, reuse and bad permissions, no cracking |
| [**pwlint**](privacy/pwlint) | Judge a password honestly and generate strong ones, offline: never prints or sends the password |
| [**pwned-local**](privacy/pwned-local) | Check passwords or SHA-1 hashes against a local HIBP-style sorted hash file with binary search, no network |
| [**secretscan**](privacy/secretscan) | Dependency-free scanner for leaked secrets in files or staged git changes, with baselines |
| [**shellhist-scrub**](privacy/shellhist-scrub) | Find and mask passwords, tokens and credentials typed into your zsh/bash history |

## Security checks for your own systems

| Tool | What it does |
|---|---|
| [**authlog-summary**](security/authlog-summary) | Read-only SSH auth log summarizer: failed logins per IP, targeted users, odd successes |
| [**elfcheck**](security/elfcheck) | checksec-style ELF hardening checker (PIE, NX, RELRO, canary, FORTIFY, RPATH) that never executes anything |
| [**fimcheck**](security/fimcheck) | Simple file integrity monitor: SHA-256 baseline and change report |
| [**headercheck**](security/headercheck) | Grade the HTTP security headers of a site you operate, with fixes |
| [**iocgrep**](security/iocgrep) | Scan logs and files for IOCs (IPs, CIDRs, domains, URLs, hashes), defang-aware, with file hashing and --json |
| [**jwtlint**](security/jwtlint) | Offline JWT inspector that flags alg none, missing expiry and sensitive claims, without verifying signatures |
| [**listenwatch**](security/listenwatch) | See what is listening on your machine and who can reach it: flags risky exposed services and new listeners |
| [**mailtriage**](security/mailtriage) | Offline e-mail header triage: SPF/DKIM/DMARC, spoofing signs, relay path and a risk verdict |
| [**pathaudit**](security/pathaudit) | Audit your PATH for current-dir hijack, writable or foreign-owned dirs, symlinks, duplicates and shadowed commands |
| [**permaudit**](security/permaudit) | Read-only file permission auditor: world-writable, SUID, loose keys and .env files |
| [**sshcfg-audit**](security/sshcfg-audit) | Offline auditor for sshd_config and ssh client config with fix suggestions |
| [**sshkey-audit**](security/sshkey-audit) | Read-only audit of ~/.ssh: keys without passphrase, weak key types, loose permissions, risky authorized_keys |
| [**sudoers-audit**](security/sudoers-audit) | Lint sudoers files for NOPASSWD:ALL, broad rules, wildcards, shell-escape commands and risky Defaults |
| [**symlinkcheck**](security/symlinkcheck) | Scan a directory tree for dangling, escaping, looping and sensitive-target symlinks without following them |
| [**systemd-audit**](security/systemd-audit) | Lint systemd service files offline: root services, missing sandboxing, plain-text secrets, programs in /tmp, risky capabilities |
| [**urlcheck**](security/urlcheck) | Spot phishing signs in a URL without opening it: look-alike domains, @ tricks, obfuscated IPs |

## Cloud, APIs and DNS

| Tool | What it does |
|---|---|
| [**apispec-lint**](cloud/apispec-lint) | Security lint of OpenAPI 3.x and Swagger 2.0 JSON specs: http servers, missing auth, weak OAuth, sensitive fields |
| [**iamlint**](cloud/iamlint) | Offline linter for AWS IAM, S3, KMS and SQS policy JSON: wildcards, public principals, PassRole, privilege-escalation combos |
| [**planguard**](cloud/planguard) | Report risky Terraform plan changes before apply: destroy/replace of critical resources, open ports, public S3, encryption off |
| [**zonelint**](cloud/zonelint) | Offline lint of BIND DNS zone files: SOA/NS sanity, CNAME conflicts, SPF/DMARC/CAA, takeover-prone targets |

## Web servers and e-mail

| Tool | What it does |
|---|---|
| [**cookiecheck**](web/cookiecheck) | Offline lint of Set-Cookie headers, HTTP responses and HAR files: missing flags, prefix violations, broad Domain |
| [**dmarc-report**](web/dmarc-report) | Summarise DMARC aggregate report XML (also .gz/.zip) offline: per-source alignment, failing senders, pass rate |
| [**mailauth-lint**](web/mailauth-lint) | Offline linter for SPF, DMARC and DKIM DNS record text: lookup limits, weak policy, short keys |
| [**nginxcheck**](web/nginxcheck) | Lint nginx configs for TLS weaknesses, missing headers, alias traversal and proxy_pass SSRF smells |

## Untrusted files

| Tool | What it does |
|---|---|
| [**csvguard**](files/csvguard) | Scan CSV/TSV for spreadsheet formula injection with cell coordinates; writes an atomic sanitized copy |
| [**trojansrc**](files/trojansrc) | Scan source files for Trojan Source attacks: bidi controls, invisible characters, homoglyph identifiers |
| [**zipcheck**](files/zipcheck) | Inspect zip/tar archives for zip-slip, hostile links, special files, setuid and bombs without extracting |

## Developer hygiene

| Tool | What it does |
|---|---|
| [**dockerfile-audit**](dev/dockerfile-audit) | Offline security linter for Dockerfiles: root user, unpinned images, baked-in secrets, curl\|sh |
| [**gha-audit**](dev/gha-audit) | Offline security auditor for GitHub Actions workflows: unpinned actions, script injection, risky triggers |
| [**npmscan**](dev/npmscan) | Offline audit of package.json and npm lockfiles for install scripts, git/http deps, odd registries, typosquats |
| [**repolint**](dev/repolint) | Is this project ready to share? Offline checklist for README, licence, tracked secrets, tests, CI and broken README links |
| [**reqpin**](dev/reqpin) | Supply-chain audit for pip requirements files: unpinned versions, missing hashes, typosquat lookalikes |
| [**signcheck**](dev/signcheck) | Audit git commit-signing hygiene: signature status, unsigned merges, identity/date mismatches, CI exit codes |

## Finance

| Tool | What it does |
|---|---|
| [**costmap**](finance/costmap) | Map net Sharpe across transaction costs and volatility regimes with no look-ahead labels |
| [**ohlcvlint**](finance/ohlcvlint) | Lint OHLCV price data for bad bars, duplicates, gaps, unadjusted splits, spikes and stale prices |
| [**ruinsim**](finance/ruinsim) | Bootstrap your trade list: drawdown and risk of ruin by position size, with Kelly and block resampling |
| [**slipcheck**](finance/slipcheck) | Measure real slippage and fee cost of your fills with a bootstrap interval and check your backtest cost assumption |
| [**strategy-graveyard**](finance/strategy-graveyard) | Classic trading rules on null random-walk markets: what does luck look like, and does your history beat it? |
| [**walkforward**](finance/walkforward) | Walk-forward selection test: does picking the best strategy variant on past data beat random picks out of sample? |

## Early experiments

| Tool | What it does |
|---|---|
| [**hashguard**](archive/hashguard) | Tiny single-file integrity monitor: record folder hashes, then see what changed (stdlib-only Python). For more features see fimcheck. |
| [**mini-tools**](archive/mini-tools) | Early experiments: secret scanner, SSH log analyzer, position-size calculator. Maintained successors: secretscan, authlog-summary. |

## Tests

Every tool is tested separately from its own folder:

```bash
cd security/jwtlint && python3 -m unittest -v
```

MIT licensed.
