# Changelog

## 1.0.0

First release.

- Identifies hash schemes in shadow, htpasswd and user:hash files; never prints a full hash (masked prefix plus keyed per-run fingerprint)
- Flags empty passwords, broken or legacy schemes, low bcrypt cost and rounds, hash reuse, service accounts and root with usable hashes, password-age problems, file permissions and ownership
- No cracking, no wordlists, no network; `--json`, `--fail-on`, atomic `--output`
