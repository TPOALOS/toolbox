# expirywatch

**Never be surprised by an expiry date again.** Passport, domain name, TLS certificate, driving licence, insurance, API key,
subscription: keep them in one plain text file and let cron or your shell tell you what is coming up.

```
$ cat expiries.txt
# DATE  NAME  [warn=DAYS] [crit=DAYS] [every=1y]   # comment
2027-03-01  Passport
2026-12-15  Domain example.com   warn=90 crit=30
2026-11-20  Car insurance        every=1y
2026-11-02  Old API key

$ expirywatch check
EXPIRED 2026-11-02  Old API key                        expired 6 days ago
CRIT    2026-11-20  Car insurance                      in 12 days (renews every 1y)
WARN    2026-12-15  Domain example.com                 in 37 days
```

Everything stays on your machine. One file, standard library only.

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ops/expirywatch          # or copy expirywatch.py
expirywatch add 2027-06-30 "Health insurance" --every 1y
expirywatch check                       # only what is due soon; exit 1 if anything is
expirywatch check --all
expirywatch list --within 120           # everything due in the next 120 days, soonest first
expirywatch list --json
```

The file is `./expiries.txt`, or `$EXPIRYWATCH_FILE`, or `-f FILE`. Cron example (every morning):

```
0 8 * * *  expirywatch check -f ~/expiries.txt || expirywatch check -f ~/expiries.txt | mail -s "things expiring" me@example.com
```

## The file format

One item per line: a date, a name, then optional settings, then an optional `# comment`.

| Setting | Meaning |
|---|---|
| `warn=90` | warn this many days ahead (default 60, or `--warn`) |
| `crit=30` | critical this many days ahead (default 14, or `--crit`) |
| `every=1y` | renews on a schedule (`d`, `w`, `m`, `y`): after the date passes, the next occurrence is shown instead of "expired" |

Statuses: `OK`, `WARN`, `CRIT` (including "expires today"), `EXPIRED`. Settings on a line win over the command-line defaults.
Month-ends are handled (`every=1m` from Jan 31 gives Feb 28), and a mistake in the file is reported with its line number
and exit code `2`, never silently skipped.

Exit codes: `check` returns `0` when nothing is due, `1` when something is due or expired; `2` for a usage error or an
unreadable file. `--today YYYY-MM-DD` lets you see the future.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [certwatch](https://github.com/TPOALOS/toolbox/tree/main/ops/certwatch) · [cronnext](https://github.com/TPOALOS/toolbox/tree/main/ops/cronnext) · [dupefind](https://github.com/TPOALOS/toolbox/tree/main/ops/dupefind) · [all tools](https://github.com/TPOALOS/toolbox)
