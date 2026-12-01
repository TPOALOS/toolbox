# Changelog

## 1.0.0

First release.

- Streams `git log` (range, `--since`, `--max`) and classifies each commit by `%G?`: good, bad, unknown key, expired, revoked, missing
- Reports unsigned merge commits, author/committer identity mismatches, large author/committer date gaps, signed percentage and a per-author table
- Reports `commit.gpgsign`, `gpg.format` and whether `user.signingkey` is set, without printing its value
- Exit code controlled by `--require-signed`, `--min-signed-percent`, `--fail-on-warnings`; read-only, pins the gpg programs so a repository cannot choose what runs
