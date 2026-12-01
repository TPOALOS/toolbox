# listenwatch

**What is listening on this machine, and who can reach it?** listenwatch lists the TCP and UDP ports your machine is
listening on, says whether each is reachable only from this machine or from the network, and flags the dangerous ones
(a database, Redis or the Docker API open to every interface). Save a baseline once and get told when a **new** listener
appears.

```
$ listenwatch --tcp-only --allow 22
HIGH   tcp *:6379          redis         redis-server (pid 950)
         reachable on every network interface (redis should not face the network)
MEDIUM tcp 192.0.2.7:8443                app (pid 1001)
         reachable on the address 192.0.2.7
OK     tcp 0.0.0.0:22      ssh           sshd (pid 812)
         reachable on every network interface, port is on your allow list
```

Read-only: it only runs `ss` (Linux) or `lsof` (macOS) to list sockets. It never scans, probes or connects to anything.
One file, standard library only.

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=security/listenwatch          # or copy listenwatch.py
listenwatch                              # network-reachable listeners; exit 1 if any is unexpected
listenwatch --allow 22,443               # ports you expect to be open
listenwatch --all                        # also the ones that are local-only
sudo listenwatch                         # see the process names of other users' sockets too
listenwatch --json
```

Notice change over time:

```bash
listenwatch --write-baseline ~/.listen-baseline.json          # once, when you know the machine is clean
listenwatch --baseline ~/.listen-baseline.json                 # from cron: exit 1 on anything new, lists what disappeared
```

The baseline stores only `protocol/port/scope` (for example `tcp/22/all`), never process names or process ids, so it does
not change every time a service restarts.

## How it judges

| Scope | Meaning |
|---|---|
| `local` | bound to `127.0.0.1` / `::1`: only this machine can connect. Never a finding |
| `all` | bound to `0.0.0.0`, `::` or `*`: every network interface |
| `specific` | bound to one non-loopback address, for example your LAN IP |

A network-reachable listener is `MEDIUM`, or `HIGH` for services that should not face the network without authentication
and TLS (Redis, memcached, MongoDB, Elasticsearch, databases, Docker API, VNC, RDP, SMB, NFS, telnet and similar) unless it is
on your `--allow` list or in the baseline. `--tcp-only` ignores UDP, which desktop apps open at random.

Exit codes: `0` nothing unexpected, `1` unexpected network-reachable listeners, `2` sockets could not be listed.

## Limits

"Reachable on every interface" is not the same as "reachable from the internet": a firewall or NAT may still block it, and
listenwatch cannot see your firewall. Treat a finding as "check this", not as proof of exposure.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [sshcfg-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshcfg-audit) · [sshkey-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshkey-audit) · [authlog-summary](https://github.com/TPOALOS/toolbox/tree/main/security/authlog-summary) · [all tools](https://github.com/TPOALOS/toolbox)
