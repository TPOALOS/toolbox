# systemd-audit

**Is this systemd service sandboxed at all?** A service file that says nothing about security runs as root, can read every home
directory, keep every capability and write to the whole disk. systemd has settings that fix this in one line each, and most unit files
use none of them. `systemd-audit` reads your `.service` files, lists what is missing or risky, and gives each unit a score.

```bash
python3 systemd_audit.py examples/weak.service
```

```
examples/weak.service  score 0/100 (grade F)
  HIGH   SD001 no User= is set, so the service runs as root
         fix: Set User= to a dedicated account, or DynamicUser=yes.
  HIGH   SD020 ExecStart starts /tmp/build/app  [line 6]
         fix: Install the program in a root-owned directory such as /usr/local/bin or /opt.
  HIGH   SD023 Environment= sets DB_PASSWORD (value not shown)  [line 7]
         fix: Use LoadCredential= or an EnvironmentFile= readable only by root; unit files are world-readable.
  MEDIUM SD002 processes can gain privileges through setuid programs
         fix: NoNewPrivileges=yes stops the process and its children from gaining privileges through setuid programs.
  MEDIUM SD003 ProtectSystem is not set
         fix: ProtectSystem=strict makes the file system read-only except for what ReadWritePaths= allows.
  MEDIUM SD004 the service can read users' home directories
         fix: ProtectHome=yes hides /home, /root and /run/user from the service.
  MEDIUM SD007 every capability stays available
         fix: CapabilityBoundingSet= lists only the capabilities the service needs (empty means none).
  MEDIUM SD022 ExecStartPre uses '+': it ignores User= and the sandbox  [line 5]
         fix: Remove the prefix if the command does not need to bypass User= and the sandbox.
  LOW    SD005 the service shares /tmp with the whole system
         fix: PrivateTmp=yes gives the service its own /tmp.
  LOW    SD006 the service can see physical devices
         fix: PrivateDevices=yes hides physical devices.
  ...
```

[`examples/hardened.service`](examples/hardened.service) shows the same kind of service at 100/100. Both examples are made up.

`systemd-analyze security` is the fuller check (since systemd 250 it also has `--offline=yes`), but it needs systemd installed. This tool
only reads the files, so it also works in CI, on an extracted container image or on a laptop without systemd, and it looks for things the
analyser does not, such as plain-text secrets and programs in `/tmp`. It is read-only and never runs `systemctl`. One file, standard library only.

## Usage

```bash
pip install "git+https://github.com/TPOALOS/toolbox#subdirectory=security/systemd-audit"     # or copy systemd_audit.py
systemd-audit                                  # /etc/systemd/system
systemd-audit deploy/myapp.service             # one file (drop-ins next to it are applied)
systemd-audit rootfs/etc/systemd/system        # every .service file in a folder
systemd-audit deploy/ --fail-on medium --ignore SD009 --json
```

`--min-severity` hides the smaller findings, `--ignore RULE` skips a rule, `--list-rules` prints them.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings at or above it, `2` bad input (a missing path is an error, never a clean result).

## Rules

| Rule | Severity | Finds |
|---|---|---|
| SD001 | medium | service runs as root |
| SD002 | medium | NoNewPrivileges is not enabled |
| SD003 | medium | ProtectSystem is not strict or full |
| SD004 | medium | ProtectHome is not enabled |
| SD005 | low | PrivateTmp is not enabled |
| SD006 | low | PrivateDevices is not enabled |
| SD007 | low | CapabilityBoundingSet is not restricted |
| SD008 | low | SystemCallFilter is not set |
| SD009 | low | RestrictAddressFamilies is not set |
| SD010 | low | kernel protections are missing |
| SD011 | low | RestrictSUIDSGID is not enabled |
| SD020 | high | a program is started from a world-writable directory |
| SD021 | medium | a root service starts a program from a user's home directory |
| SD022 | medium | a command runs with full privileges (prefix + or !) |
| SD023 | high | a secret is written in plain text in the unit file |
| SD024 | high | dangerous ambient capability |
| SD025 | medium | EnvironmentFile is read from a world-writable directory |
| SD026 | info | line could not be parsed |

SD001 is **high** when the unit has no sandboxing at all, and **medium** when it has some. SD007 is **medium** for a root service,
because a root process without a restricted capability set can do almost anything.

## What it understands

- **Drop-ins**: `app.service.d/*.conf`, `name@.service.d/` for templates and the type-wide `service.d/`, in the order systemd applies
  them. A finding that comes from a drop-in names that file. An empty assignment (`ExecStart=`) resets the list.
- **DynamicUser=yes** implies `NoNewPrivileges`, `RestrictSUIDSGID`, `PrivateTmp`, `ProtectSystem=strict` and `ProtectHome=read-only`, so those are not reported.
- **Secrets**: names such as `DB_PASSWORD` in `Environment=` are reported, values are never printed. Placeholders, `${VAR}` references,
  file paths and `*_FILE` variables are ignored.

## Limits

- It checks the file, not the running system. Settings such as `ProtectSystem=strict` can break a service that writes to disk; test changes with `systemd-analyze verify` and a restart.
- Files are not executed, so it cannot see what a script started by `ExecStart=` does.
- Only `[Service]` settings are scored; sockets, timers and mounts are ignored. `%` specifiers are not expanded.
- The score is a checklist, not a measure of risk: a well-scored service can still have a vulnerable program in it.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
