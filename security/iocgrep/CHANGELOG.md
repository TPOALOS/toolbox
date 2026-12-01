# Changelog

## 1.0.0

First release.

- Reads an indicator list (IPv4/IPv6/CIDR, domains, URLs, MD5/SHA1/SHA256, e-mail addresses), normalises defanged forms
- Scans files and directories (gzip, size caps, binary skipped, symlinks not followed) with token-boundary IP matching, CIDR and subdomain matching
- `--hash-files` compares file digests with hash indicators; `--json`; exit 1 on any hit
