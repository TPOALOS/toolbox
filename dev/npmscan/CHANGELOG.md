# Changelog

## 1.0.0

First release.

- Audits package.json, package-lock.json (v1, v2, v3), npm-shrinkwrap.json and project .npmrc offline
- Install-time scripts and suspicious script content, git/http/file dependencies, untrusted or insecure resolved hosts, tarball name mismatch, missing or sha1-only integrity, loose ranges with a pinned report, typosquat look-alikes, bin shadowing, registry overrides
- `--dir` project walk with optional read of installed package.json scripts; never executes anything; `--json`, `--fail-on`, atomic `--output`
