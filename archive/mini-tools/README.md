# mini-tools

Small, dependency-free command-line tools. Pure Python 3 standard library, one file each, with tests.

| Tool | What it does |
|---|---|
| [`secretscan`](secretscan/) | Finds accidentally committed secrets (API keys, tokens, private keys) in a folder. Output is masked. Exit code 1 if something is found, so it works as a pre-commit or CI check. |
| [`sshscan`](sshscan/) | Summarizes failed SSH logins from an auth log: top attacking IPs, usernames tried, flags likely brute-force sources. |
| [`riskcalc`](riskcalc/) | Position size from account balance, risk percent, entry and stop. Includes fees, reward/risk and break-even win rate. |

## Usage

```bash
python secretscan/secretscan.py .                      # scan current folder
python secretscan/secretscan.py . --ignore "*.md"      # skip files

python sshscan/sshscan.py /var/log/auth.log --threshold 5
cat auth.log | python sshscan/sshscan.py --json

python riskcalc/riskcalc.py --balance 10000 --risk-pct 1 --entry 100 --stop 95 --target 110
```

## Tests

```bash
for d in secretscan sshscan riskcalc; do (cd $d && python -m unittest -v); done
```

## Notes

- `secretscan` uses simple patterns and will miss some secrets and flag some false positives. It is a safety net, not a guarantee. If a real secret was committed, rotate it.
- `sshscan` only reads logs. It does not block anything.
- `riskcalc` only does arithmetic and is not financial advice.

MIT licensed.
