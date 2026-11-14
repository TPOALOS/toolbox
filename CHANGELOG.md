# Changelog

## 1.0.0

First release.

- Scans a tree for dangling, escaping (absolute or `../`), looping and sensitive-target symlinks (`~/.ssh`, `/etc/shadow`, ...)
- Never follows links while walking; caps on entries and depth; control characters in names are escaped
- Every finding explains the risk and the fix; `--json`, `--fail-on`; read-only
