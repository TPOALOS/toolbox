# pwhash-audit

**Find the weak spots in a password-hash file without cracking anything.** `/etc/shadow` copies, `.htpasswd` files and exported
`user:hash` lists tend to hide the same problems: an account with no password, MD5-crypt or unsalted `{SHA}` hashes from 2008, bcrypt at
cost 4, the same hash on five accounts, a service account that can log in, a root hash that should be locked. pwhash-audit identifies each
scheme from its prefix and reports those problems. It does not crack, guess, use wordlists, execute anything or touch the network, and it
never prints a full hash: you see the scheme, a masked prefix such as `$6$****` and a short keyed fingerprint.

Output below is real, captured from `pwhash_audit.py` on synthetic files (made-up hashes, example users). The `--list` account table is left out here for
length; `--list` prints one row per account.

```
$ python3 pwhash_audit.py --now 1767225600 --no-stat shadow.sample htpasswd.sample
pwhash-audit 1.0.0 (hashes are never printed; fp is a per-run keyed fingerprint)
FILE shadow.sample (shadow, 14 accounts)
FILE htpasswd.sample (htpasswd, 5 accounts)

CRITICAL empty-password         [shadow.sample] line 8 user 'guest': empty password field: account has no password
HIGH     broken-scheme          [htpasswd.sample] line 2 user 'web2': sha1-unsalted is broken or unsalted and trivially guessable offline
HIGH     broken-scheme          [htpasswd.sample] line 3 user 'web3': sha1-unsalted is broken or unsalted and trivially guessable offline
HIGH     plaintext-suspected    [htpasswd.sample] line 5 user 'web5': value matches no known hash format and is short; it may be a plaintext password (length 6)
HIGH     broken-scheme          [shadow.sample] line 12 user 'olddes': des-crypt is broken or unsalted and trivially guessable offline
HIGH     plaintext-suspected    [shadow.sample] line 13 user 'pw': value matches no known hash format and is short; it may be a plaintext password (length 7)
MEDIUM   weak-scheme            [htpasswd.sample] line 1 user 'web1': apr1-md5 is a legacy scheme; migrate to yescrypt, bcrypt or argon2id
MEDIUM   duplicate-hash         [htpasswd.sample] line 2 user 'web2': 2 accounts share hash fp:413abca9 (unsalted scheme: identical hash means identical password): web2, web3
MEDIUM   root-has-hash          [shadow.sample] line 1 user 'root': root has a usable password hash (sha512-crypt); prefer a locked root and sudo
MEDIUM   duplicate-hash         [shadow.sample] line 1 user 'root': 5 accounts share hash fp:ed584a06 (identical salted hash: same password reused or hash copied): root, alice, bob, zed, clone
MEDIUM   low-bcrypt-cost        [shadow.sample] line 5 user 'dave': bcrypt cost 4 is below 10
MEDIUM   weak-scheme            [shadow.sample] line 6 user 'erin': md5-crypt is a legacy scheme; migrate to yescrypt, bcrypt or argon2id
MEDIUM   low-rounds             [shadow.sample] line 7 user 'frank': sha512-crypt rounds=1000 is below 5000
MEDIUM   lastchg-future         [shadow.sample] line 7 user 'frank': last password change is 79545 days in the future (clock skew or tampering)
MEDIUM   service-account-hash   [shadow.sample] line 9 user 'www-data': service account has a usable password hash (yescrypt); lock it with '!' or '*'
LOW      never-expires          [shadow.sample] line 1 user 'root': password never expires (max-age 99999)
LOW      password-old           [shadow.sample] line 6 user 'erin': password last changed 5454 days ago (limit 730)
LOW      never-expires          [shadow.sample] line 6 user 'erin': password never expires (max-age 99999)
INFO     locked-hash-retained   [shadow.sample] line 11 user 'zed': account is locked but a hash is kept (sha512-crypt)

Summary: 19 findings (1 critical, 5 high, 9 medium, 3 low, 1 info) across 19 accounts
```

`--now` pins the clock so password-age results are reproducible. `--no-stat` skips file-permission checks; without it the tool also
reports world-readable or group-writable shadow files and a shadow file not owned by root.

## Usage

```
python3 pwhash_audit.py FILE [FILE ...]            # shadow, htpasswd or user:hash lines; '-' reads stdin
python3 pwhash_audit.py --json /etc/shadow --passwd /etc/passwd
python3 pwhash_audit.py --list --fail-on high .htpasswd
```

| Option | Meaning |
|---|---|
| `--format auto\|shadow\|htpasswd\|generic` | auto: 9-field lines are shadow; a name containing `htpasswd` is htpasswd; otherwise generic |
| `--passwd FILE` | read a passwd file to identify service accounts (uid below `--uid-min`, nologin shells) and extra uid 0 accounts |
| `--list` | also print every account with scheme, mask and fingerprint |
| `--json` | machine-readable report (accounts, findings, summary; never hashes) |
| `--fail-on LEVEL` | lowest severity giving exit 1: info, low (default), medium, high, critical |
| `--min-bcrypt-cost N` / `--min-rounds N` / `--max-age-days N` | policy thresholds (10 / 5000 / 730) |
| `--no-stat` | skip permission and ownership checks |
| `--max-bytes N` | read at most N bytes per file (default 8 MiB) |
| `--output FILE` | write the report atomically (mode 600) instead of stdout |

## What it checks

- Scheme from prefix: MD5-crypt `$1$`, SHA-256/512-crypt `$5$` `$6$` (with `rounds=`), yescrypt `$y$`, scrypt `$7$`, bcrypt `$2a$ $2b$ $2y$` (with cost; `$2x$` and `$2$` flagged), argon2 variants (with m/t/p), `$apr1$`, `{SHA}`, `{SSHA}`, phpass, sha1-crypt, BSDi, 13-character DES crypt, raw hex digests
- Locked (`!`, `*`, `!!`, `*LK*`), empty (no password), locked-with-hash-kept, `x` placeholders
- Plaintext suspicion: short value that matches no known format
- Empty password, broken or legacy scheme, low bcrypt cost, low `rounds=`, weak argon2 parameters
- Identical hashes across users or files (reuse), repeated user names
- Service accounts with usable hashes, root with a usable hash, non-root uid 0 (with `--passwd`)
- Shadow aging fields: last change in the future, never expires, very old, forced change, expired account
- File mode and ownership (shadow: world access, group write, executable bits, owner not root; htpasswd: world-writable, world-readable), symlink noted

Fingerprints (`fp:`) are HMAC-SHA256 values with a random per-run key. They let you see which accounts match without giving anyone a way
to confirm a password guess, and they change on every run.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no findings at or above `--fail-on` |
| 1 | findings at or above `--fail-on` |
| 2 | usage error or an input file could not be read (binary, missing, not a regular file); other files are still reported |

## Limits

- It looks at what the file says, not at what the system does: PAM policy, `login.defs`, `pam_pwquality`, SSH settings and NSS sources are not read.
- Duplicate detection needs identical hash strings. Salted schemes only collide when a hash was copied or a salt reused; two users with the same password and different salts are not detected (that would need cracking, which this tool will not do).
- Plaintext detection is a guess from shape. A 13-character plaintext password made of letters and digits looks exactly like DES crypt, and Apache on Windows legitimately allows plaintext.
- Service-account detection uses a built-in name list, `_` prefixes and, with `--passwd`, uid and shell. A custom service account with a normal name and uid is missed.
- Parameters inside yescrypt and scrypt strings are not evaluated; only the scheme is recorded.
- Hash structure is checked loosely (character sets and lengths), not by verifying anything.
- htdigest files (`user:realm:hash`) are not specifically supported.
- Tested on Python 3.9 and 3.14 with synthetic data only; not validated against a large corpus of real shadow files.

## Tests

```
python3 -m unittest -v
```

MIT licensed.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [exifstrip](https://github.com/TPOALOS/toolbox/tree/main/privacy/exifstrip) · [secretscan](https://github.com/TPOALOS/toolbox/tree/main/privacy/secretscan) · [githook-guard](https://github.com/TPOALOS/toolbox/tree/main/privacy/githook-guard) · [all tools](https://github.com/TPOALOS/toolbox)
