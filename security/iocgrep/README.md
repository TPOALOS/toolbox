# iocgrep

**Answer "have we seen any of these indicators?" without writing a one-off grep pipeline.** After a threat report you usually have a
list of IPs, CIDR ranges, domains, URLs, file hashes and e-mail addresses, often defanged (`hxxp://`, `example[.]com`), and a pile of
logs. Plain `grep -f` fails on defanging, matches `1.2.3.4` inside `11.2.3.45`, ignores CIDR ranges and subdomains, and prints
secrets from the surrounding line. iocgrep normalises the list, scans files and directories (gzip included) on proper token
boundaries, and reports `file:line`, the indicator, what actually matched, and a short redacted snippet. It only reads; it never
executes or imports anything it inspects.

```
$ cat iocs.txt
# demo indicators
198.51.100.0/24   # scanner range
203.0.113.7
hxxp://example[.]com/dl/payload.bin
bad[.]example[.]com
attacker[at]example[.]com
sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae

$ iocgrep iocs.txt logs/app.log --hash-files drop --context 25
logs/app.log:1: cidr 198.51.100.0/24 (matched 198.51.100.23)  | ...password for admin from 198.51.100.23 port 5022 password=***...
logs/app.log:3: ip 203.0.113.7  | ...m/dl/payload.bin 200 via 203.0.113.7
logs/app.log:3: url http://example.com/dl/payload.bin (matched example.com/dl/payload.bin)  | ...0:01:00 proxy GET http://example.com/dl/payload.bin 200 via 203.0.113.7
logs/app.log:4: domain bad.example.com (matched cdn.bad.example.com)  | ...01-05 10:02:00 dns query cdn.bad.example.com A
logs/app.log:5: email attacker@example.com  | ...01-05 10:03:00 mail from attacker@example.com to s***@example.com
drop/sample.dat: sha256 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae (file digest)

Summary
      1 hit(s) in 1 file(s)  cidr 198.51.100.0/24
      1 hit(s) in 1 file(s)  ip 203.0.113.7
      1 hit(s) in 1 file(s)  url http://example.com/dl/payload.bin
      1 hit(s) in 1 file(s)  domain bad.example.com
      1 hit(s) in 1 file(s)  email attacker@example.com
      1 hit(s) in 1 file(s)  sha256 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
  6 of 6 indicators matched, 6 total hit(s)
  scanned 1 file(s) (5 lines, 0 gzip), skipped 0 binary, 0 symlink(s) not followed
  hashed 1 file(s), 1 digest match(es)
```

Line 2 of that log mentions `11.198.51.100`; it is correctly **not** reported for `198.51.100.0/24`. The sample log is synthetic and uses
only documentation address ranges and `example.com`.

One file, standard library only, Python 3.9 or newer.

## Indicator file

One indicator per line. Blank lines and `#` comments are ignored (a trailing ` # note` too). Only the first whitespace-separated token of a
line is used.

| Kind | Example | Matching |
|---|---|---|
| IPv4 / IPv6 | `192.0.2.1`, `2001:db8::1` | token boundaries; IPv6 compared by value, so compressed and expanded forms match; IPv4-mapped IPv6 matches the IPv4 indicator |
| CIDR | `198.51.100.0/24`, `2001:db8::/32` | any IP inside the range |
| Domain | `example.com`, `*.example.com` | the host and every subdomain; `--exact` for the host only; `notexample.com` never matches |
| URL | `hxxp://example[.]com/a.bin` | scheme-insensitive, case-insensitive prefix match on host + path (`example.com/a.bin` in a proxy log matches; `/a.binx` does not) |
| MD5 / SHA1 / SHA256 | 32, 40 or 64 hex characters | whole hex token only, case-insensitive |
| E-mail | `bad@example.com` | whole address |

An optional `type:value` prefix forces the kind (`ip`, `cidr`, `domain`, `url`, `md5`, `sha1`, `sha256`, `hash`, `email`) and rejects the
line when the value does not fit. Defanged forms are normalised: `hxxp://`, `hxxps://`, `fxp://`, `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[://]`,
`[/]`, `[@]`, `[at]`. Lines that are not understood are skipped with a warning (and listed in `--json`).

## Usage

```
iocgrep INDICATORS PATH [PATH ...] [--hash-files PATH] [--exact] [--json]
        [--max-size MB] [--max-hash-size MB] [--max-hits N] [--context N]
```

- `PATH` can be files or directories (recursive, sorted). Gzip is detected by its magic bytes. Files with a NUL byte in the first 8 KiB are
  skipped as binary. Symlinks are never followed, including a symlink given on the command line.
- `--max-size MB` (default 100) caps bytes read per file, after decompression for gzip, which also bounds decompression bombs. A file that hits
  the cap is reported as truncated. Lines longer than 1 MiB are scanned in 1 MiB pieces.
- `--hash-files PATH` (repeatable) hashes every regular file under PATH (default cap 1024 MB, `--max-hash-size`) and reports those whose digest
  is in the list. It needs at least one hash indicator.
- `--context N` characters of snippet each side (default 40, 0 disables). Snippets are redacted on a best-effort basis: `password=`, `token=`,
  `api_key=` style values, `Bearer` tokens, `user:pass@` in URLs, JWTs, AWS-style access key IDs, and the local part of e-mail addresses that are
  not themselves indicators. Control characters are printed as `\xNN`.
- `--max-hits N` limits the listing (default 1000, 0 = unlimited); the counts stay complete.
- `--json` prints one JSON document: `summary`, per-indicator `indicators` counts, `hits`, `hash_hits`, `errors`, skipped indicator lines.
- The indicator file itself is not scanned if it sits inside a scanned directory.

## Exit codes

`0` no indicator found, `1` at least one hit (log hit or digest hit), `2` usage or input error (unreadable or empty indicator list, missing scan
path, bad option). Unreadable files found during a scan are warnings on stderr and in `--json` `errors`; they do not change the exit code, so
check that list when coverage matters.

## Limits

- It matches text. It does not decode base64, URL-encoding, UTF-16 (files with NUL bytes are skipped as binary), `.zip`, `.bz2`, `.xz`, `.zst` or
  rotated archives other than gzip, and it does not parse structured formats such as JSON escapes or pcaps.
- A match is a string match, not proof of compromise: shared hosting IPs, CDNs and reused addresses produce false positives; an absence of hits does not
  mean absence of activity.
- An indicator split across two pieces of a line longer than 1 MiB, or cut off by the size cap, is missed. Reads past `--max-size` are not examined.
- Domains are matched on dot-separated hostname tokens, so a name split by spaces or written with escaped dots (`example\.com` in a regex dump) is not found.
  A domain indicator also matches the domain part of an e-mail address.
- URL matching ignores case in the path and does not decode percent-escapes.
- Snippet redaction is heuristic. Review output before sharing it; use `--context 0` to print no log content at all.
- Hash indicators only match digests of whole files (`--hash-files`) or hex strings that appear in text; there is no fuzzy hashing.
- Not tested against very large indicator sets (millions of lines) or on Windows.

## Tests

```
python3 -m unittest -v
```

Uses synthetic data only and temporary directories.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [listenwatch](https://github.com/TPOALOS/toolbox/tree/main/security/listenwatch) · [sshcfg-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshcfg-audit) · [sshkey-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshkey-audit) · [all tools](https://github.com/TPOALOS/toolbox)
