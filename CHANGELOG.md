# Changelog

## 1.0.0

First release.

- Inspects zip, tar, tar.gz, tar.bz2 and tar.xz without extracting; format detected by magic bytes
- Flags path traversal, absolute and drive-letter paths, escaping symlinks and hardlinks, writes through symlinks, device and special files, setuid/setgid, duplicate and case-colliding names, Windows-reserved names, control and bidi characters
- Decompression-bomb heuristics: declared total size, ratio, member count, overlapping zip entries, nested archives; hard caps on decompressed bytes and members
- Per-member findings, `--json`, severity filter; exit 0 clean, 1 findings, 2 input error
