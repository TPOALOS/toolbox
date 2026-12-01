# Changelog

## 1.0.0

First release.

- Parses BIND master-file zones ($ORIGIN, $TTL, parentheses, comments, quoted TXT) and lints SOA, NS, CNAME, MX, TTL, SPF, DMARC, CAA and address records
- Flags takeover-prone CNAME targets as "verify the target still exists"; never performs DNS lookups
- Text and `--json` output; exit codes 0 clean, 1 findings, 2 usage or input error
