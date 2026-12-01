# signcheck

**See how well a repository's commits are actually signed, and fail a check when they are not.** Turning on `commit.gpgsign` is easy; knowing
that every commit on `main` still carries a valid signature, that merge commits are not the unsigned gap, and that "signed" does not just mean "has a
signature blob nobody can verify" is not. signcheck reads `git log` (read-only), classifies every commit by git's own signature status, flags
author/committer mismatches and odd date gaps, and gives a per-author table and a percentage you can gate a pipeline on. It never changes the
repository and never runs hooks.

Demo on a synthetic repository (SSH-signed commits, one forgotten signature, an unsigned merge, a commit by another author, and an old patch
applied later):

```
$ signcheck --min-signed-percent 80
signcheck: . (HEAD)
config: commit.gpgsign=true  gpg.format=ssh  user.signingkey=set (value hidden)

Commits
  c0d318b8af  good           Ann Example <ann@example.com> date-skew
  cacbd79696  missing        Ann Example <ann@example.com> [merge] unsigned-merge
  245306d988  missing        Ann Example <ann@example.com>
  4ad17965d8  missing        Bob Example <bob@example.com> identity-mismatch

Summary
  commits examined      6
  valid signature       3 (50.0%)
  signature present     3 (50.0%)
  by status             good 3, missing 3
  merge commits         1 (unsigned: 1)
  identity mismatches   1 (author differs from committer)
  date skew > 7 day(s)  1

Per author
  author                                       commits   valid missing  valid%
  Ann Example <ann@example.com>                      5       3       2   60.0%
  Bob Example <bob@example.com>                      1       0       1    0.0%

FAIL
  50.0% of commits have a valid signature, below the required 80.0%
$ echo $?
1
```

One file, standard library only, Python 3.9 or newer, needs `git` on the PATH.

## What it reports

- **Signature status** per commit from `%G?`: `good` (G), `good-untrusted` (U, valid signature, key validity unknown), `bad` (B), `unknown-key`
  (E, cannot be checked, usually the key is not in your keyring or allowed-signers file), `expired` (X signature, Y key), `revoked` (R), `missing` (N).
- **Unsigned merge commits**, the usual hole in "we sign everything" policies.
- **Identity mismatch**: author and committer differ by e-mail (`identity-mismatch`) or only by name (`name-mismatch`). Often legitimate (a web
  merge button, a rebase by someone else); it is shown so you can decide.
- **Date skew**: committer date more than `--max-skew-days` (default 7) from the author date. Rebases and cherry-picks cause this legitimately.
- **Percentages**: `valid signature` (good or good-untrusted) and `signature present` (anything but missing).
- **Per-author table**, grouped by author e-mail (case-insensitive).
- **Config**: `commit.gpgsign`, `gpg.format`, and whether `user.signingkey` is set. Its value is never printed, in text or JSON.
- Notes for shallow clones (history is truncated), repositories with no commits, and a missing `gpg` binary.

## Usage

```
signcheck [REV] [-C PATH] [--since DATE] [--max N]
          [--require-signed] [--min-signed-percent P] [--presence-only] [--fail-on-warnings]
          [--max-skew-days D] [--list problems|all|none] [--max-list N] [--max-authors N]
          [--trust-repo-config] [--json]
```

- `REV` is any revision or range (`main..HEAD`, `v1.0..v2.0`); default `HEAD`. `--since` and `--max` map to `git log --since` and `--max-count`.
- By default only problem commits are listed (`--list problems`); `--list all` lists every commit, `--list none` only the summary. Listings are capped by `--max-list`
  (default 100); the counters always cover every commit examined.
- `--require-signed` fails unless every commit has a **valid** signature. `--min-signed-percent P` fails below P percent. With `--presence-only` both count
  any signature, even a bad or unverifiable one. `--fail-on-warnings` also fails on unsigned merges, identity mismatches and date skew.
- `--json` prints one document (`summary`, `warnings`, `commits`, `authors`, `config`, `policy`).
- Zero commits: reported as such, no policy can fail (nothing to violate).

## Exit codes

`0` ok, including when no policy option was given (signcheck then only reports); `1` a policy option failed; `2` usage error, not a git repository, or `git log`
failed (for example an unknown revision).

## How it stays read-only and safe

- Only `git log`, `git rev-parse` and `git config --get` are issued; the built-in runner refuses any other subcommand. Output is streamed, one record at a time, so
  large histories do not have to fit in memory. Records are NUL-terminated and fields use `0x1f`, so unusual characters in names cannot break parsing; a record that
  still does not parse is counted as malformed and skipped.
- Verifying signatures makes git run a program, and a repository's own config can name that program (`gpg.program`). signcheck therefore passes
  `-c gpg.program=gpg`, `gpg.openpgp.program`, `gpg.x509.program=gpgsm` and `gpg.ssh.program=ssh-keygen` on the command line, which wins over repository config. This was tested with a
  repository whose `gpg.program` points at a marker script: plain `git log` runs it, signcheck does not. `--trust-repo-config` turns the pins off if you really need a
  custom path. It also passes `core.hooksPath=/dev/null` and `--no-pager`.
- Names and keys printed to the terminal have control characters escaped.
- Tests use throwaway repositories with fake `example.com` identities, an isolated `HOME` and `/dev/null` for global and system git config.

## Limits

- Signature status is only as good as the local environment: `%G?` needs the signer's key in your GnuPG keyring, or an allowed-signers file for SSH signing
  (`gpg.ssh.allowedSignersFile`). Without them, genuinely signed commits show as `unknown-key` or can read as `missing`. Run it where verification works.
- If the signer's trust is not established, git reports `good-untrusted`; signcheck counts that as valid. It does not judge whether the *key* is one you should trust.
- X.509 (S/MIME) signing is only exercised through git itself; this tool's tests cover unsigned commits and SSH signatures made with a real `ssh-keygen`, and use synthetic
  log output for the other statuses. OpenPGP verification was not run against a real keyring in testing.
- Identity mismatch and date skew are heuristics, not violations.
- Shallow clones and `--since`/`--max` only cover the commits git returns; merge detection on a shallow boundary sees the grafted parents.
- Only commit signatures are checked, not tag signatures, and not whether the signing key matches the author identity.
- Server-side facts (branch protection, "vigilant mode") are outside its view.

## Tests

```
python3 -m unittest -v
```

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [repolint](https://github.com/TPOALOS/toolbox/tree/main/dev/repolint) · [gha-audit](https://github.com/TPOALOS/toolbox/tree/main/dev/gha-audit) · [dockerfile-audit](https://github.com/TPOALOS/toolbox/tree/main/dev/dockerfile-audit) · [all tools](https://github.com/TPOALOS/toolbox)
