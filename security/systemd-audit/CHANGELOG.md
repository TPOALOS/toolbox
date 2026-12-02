# Changelog

## 1.0.0

First release.

- 18 rules: root services, missing sandboxing (NoNewPrivileges, ProtectSystem, ProtectHome, PrivateTmp, PrivateDevices, capabilities, system calls, address families, kernel protections, setuid files), programs started from /tmp or a home directory, `+`/`!` command prefixes, plain-text secrets in `Environment=`, risky ambient capabilities, unreadable lines.
- Applies drop-ins (`name.service.d/*.conf`, template and type-wide folders) in systemd's order, honours empty assignments and the settings `DynamicUser=yes` implies.
- A hardening score and grade per unit; `--fail-on`, `--min-severity`, `--ignore`, `--json`. Secret values are never printed.
