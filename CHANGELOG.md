# Changelog

## 1.0.0

First release.

- Lints sudoers files and sudoers.d directories: NOPASSWD:ALL, full-root rules, wildcards, writable command paths, shell-escape programs, env_keep risks, !authenticate, missing Defaults, includes, file mode and owner, syntax oddities
- Parses User_Alias, Runas_Alias, Host_Alias and Cmnd_Alias (nested, cycle-safe) and sticky tags
- Read-only; never runs sudo or visudo; text and `--json` output; exit code 0 clean, 1 findings, 2 input error
