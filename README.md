# hashguard

A tiny file integrity monitor. Record the hashes of a folder, then later check what changed.
Pure Python 3 standard library, one file, with tests.

Useful for noticing unexpected changes in config folders, web roots, backups, or downloaded tools.

## Usage

```bash
# 1. record a baseline
python hashguard.py init /etc/myapp -o manifest.json

# 2. later, check against it
python hashguard.py check /etc/myapp -m manifest.json
```

Example output:

```
MODIFIED  settings.conf
NEW       backdoor.sh
MISSING   old.log

3 change(s) found.
```

Options:

- `--algo sha256|sha512|sha1|md5` (init only, default `sha256`)
- `--ignore "*.log"` skip files by glob (repeatable)

Exit codes: `0` no changes, `1` changes found, `2` usage error. This makes it easy to use in cron jobs or scripts.

## Tests

```bash
python -m unittest -v
```

## Limits

- It detects changes, it does not prevent them.
- Keep the manifest somewhere an attacker cannot also edit (another machine, read-only media), otherwise they can update it too.
- Symlinks are skipped. `.git`, `node_modules`, `.venv` and `__pycache__` are skipped.

MIT licensed.
