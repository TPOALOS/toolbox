# portlens

A **defensive attack-surface scanner** in the spirit of nmap, built for one job: finding out what
*your own* hosts expose. Pure Python (standard library only), one command, readable output, and
guardrails that keep it on the defensive side.

It tells you which TCP ports are open, what is listening (SSH, HTTP, TLS, databases...), what is
risky about it, and, with `diff`, what **changed** since the last scan.

## Guardrails (the philosophy)

portlens deliberately does **not** try to be a stealth or exploitation tool:

- **Scope guard:** targets outside private, loopback and link-local space are refused. Scanning
  public addresses needs both `--allow-public` and `--i-am-authorized`, is capped at 256 hosts, and prints a notice.
  Hostnames are resolved first and judged by the addresses they point to.
- **Plain `connect()` scans only:** no raw packets, no SYN/FIN/Xmas tricks, no spoofing, decoys,
  fragmentation or timing evasion. Scans are visible in your logs, as they should be.
- **Polite by default and capped:** at most 300 connection attempts/s (hard cap 5000) and 128 parallel
  connections (hard cap 1000).
- **Passive identification only:** it reads banners, sends one `HEAD /` request and performs a TLS
  handshake. No exploit scripts, no password guessing, no vulnerability probes.
- **Policy, not payloads:** the output is findings and a policy check you can run in CI or cron.

Only scan networks you own or are explicitly authorized to test.

## Quick start

Requires Python 3.8+ (tested on 3.14). Run from the repository root:

```bash
python3 -m portlens scan 192.168.1.0/24                  # top 100 ports on a /24
python3 -m portlens scan nas.lan router.lan -p 22,80,443,8000-8100
python3 -m portlens scan -iL hosts.txt --top 1000 --format json --save today.json
python3 -m portlens diff last-week.json today.json       # what changed?
```

Example output (from a scan of a lab host):

```
192.168.1.20 (nas.lan): host is up (0.8 ms latency)
  PORT       STATE  SERVICE        DETAIL
  22/tcp     open   ssh            OpenSSH 9.2p1
  80/tcp     open   http           nginx 1.22.1; HTTP 301
  443/tcp    open   https          nginx 1.22.1; TLSv1.3; CN=nas.lan, expires 2026-05-01, self-signed; HTTP 200
  Not shown: 97 closed, 0 filtered

Findings (3):
  [LOW   ] version-disclosure    192.168.1.20:80  server header reveals nginx/1.22.1
  [LOW   ] self-signed-cert      192.168.1.20:443  Self-signed certificate (nas.lan)
```

## Options

| Option | Meaning |
|--------|---------|
| `TARGET...`, `-iL FILE` | IP, hostname, CIDR (`192.168.1.0/24`), range (`192.168.1.10-20` or `...10-192.168.2.5`), or a file with one per line |
| `-p PORTS` / `--top N` | `22,80,8000-8100`, `top100`, or `-` for all 65535 (default: top 100) |
| `--timeout`, `--retries`, `--rate`, `--concurrency` | pace and patience (see caps above) |
| `--no-probes` | only test ports; no banner/HTTP/TLS probes |
| `--skip-discovery` | do not pre-check that hosts are up (hosts that drop all probes look "down" otherwise) |
| `--policy FILE` | allow/deny policy (`portlens policy-example` prints one) |
| `--no-risk-rules`, `--risk-loopback` | turn the built-in exposure rules off, or apply them to 127.0.0.0/8 too |
| `--format text\|json\|csv`, `--save FILE` | output, plus a JSON file for `diff` |

Exit codes: `0` no HIGH/MEDIUM findings, `1` findings (or exposure growth for `diff`), `2` error or refused scope.

## What it reports

**Built-in exposure rules** (judged by the service actually found, not just the port number; skipped on loopback):
Telnet, Docker API, Redis, Memcached, MongoDB, Elasticsearch, etcd, VNC, kubelet (HIGH); databases, RDP, SMB, FTP, rpcbind (MEDIUM);
message brokers (LOW); SSH protocol 1 (HIGH).

**TLS checks:** legacy protocol (TLS 1.0/1.1, SSLv3), expired / expiring (<14 days HIGH, <30 days MEDIUM) / not-yet-valid
certificates, self-signed certificates, and certificate names that do not cover the hostname (a `*` covers exactly one label).
Certificates are read with a small built-in X.509 reader; no third-party libraries.

**Information leaks:** version numbers in `Server` / `X-Powered-By` headers (LOW).

**Policy** (`--policy policy.json`):

```json
{
  "rules": [
    {"targets": ["192.168.1.0/24"], "allow": [22, 80, 443]},
    {"targets": ["192.168.1.10"], "allow": [22, 3306]},
    {"targets": ["nas.lan"], "allow": [22, 445]}
  ],
  "default_allow": [],
  "deny": [23, 2375, 6379],
  "require": [22]
}
```

Open ports not allowed for a host are `unexpected-open-port` (MEDIUM); ports in `deny` are `forbidden-port-open` (HIGH);
`require` ports that are closed on a live host are `required-port-closed` (MEDIUM).

**Drift detection:** `portlens diff old.json new.json` lists new hosts, hosts that stopped responding, opened and closed ports,
changed services/versions and changed certificates, and exits `1` when exposure grew. Run a scan from cron, save the JSON, diff it.

## How it works

```
portlens/targets.py   target expansion and the scope guard
portlens/ports.py     port specs, top-ports list, service names
portlens/scanner.py   rate-limited connect scanner, discovery, banner/HTTP/TLS probes
portlens/services.py  passive banner and HTTP identification
portlens/tlsinfo.py   TLS handshake inspection and a bounds-checked DER/X.509 reader
portlens/findings.py  exposure rules, TLS rules, policy engine
portlens/diff.py      scan-to-scan comparison
portlens/output.py    text / JSON / CSV
portlens/cli.py       command line
```

## Limitations

- TCP connect scanning only: no UDP, no raw-packet techniques, no OS fingerprinting.
- Host discovery uses TCP connects to a few common ports. A host that silently drops all of them looks "down"; use `--skip-discovery` for those.
- "filtered" means no answer within the timeout, which can also be a slow or lossy network. Raise `--timeout`/`--retries` when in doubt.
- Service identification is heuristic (banners and one HTTP/TLS probe). It can be wrong, and it does not check for vulnerabilities.
- Legacy TLS detection depends on what your local OpenSSL still allows clients to negotiate.
- Scanning generates connection attempts that your IDS/firewall may log or alert on. Tell the people who run those systems first.

## Tests

```bash
python3 -m unittest -v
```

102 tests against throwaway servers bound to `127.0.0.1` (banners, HTTP, TLS), covering scope-guard refusals, rate limiting and caps,
retry behaviour, DER/X.509 parsing (including fuzzed input), policy and diff logic, and every CLI path. The tests never scan any
external address. TLS tests generate a temporary self-signed certificate with the `openssl` command and are skipped if it is missing;
no keys or certificates are stored in the repository.

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [pcaplens](https://github.com/TPOALOS/toolbox/tree/main/apps/pcaplens) · [ctfhost](https://github.com/TPOALOS/toolbox/tree/main/apps/ctfhost) · [pocketledger](https://github.com/TPOALOS/toolbox/tree/main/apps/pocketledger) · [all tools](https://github.com/TPOALOS/toolbox)
