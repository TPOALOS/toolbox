# diskwatch

**Know that a disk is filling up before it is full.** diskwatch reports space and inode usage with warning and critical
levels, and, if you let it remember each run, how many days are left at the current growth rate. When something is eating
the disk, `--top` shows what.

```
$ diskwatch / /data --history ~/.diskwatch.jsonl --top 5 --top-dir /data
OK   /                      41.3%  198.2 GB used of 480.1 GB, 281.9 GB free; inodes 6.0%
WARN /data                  71.0%  710.0 GB used of 1000.0 GB, 290.0 GB free; inodes 2.1%; full in ~9.8 days at the current rate

Biggest items in /data:
   412.8 GB  video-cache/
   180.1 GB  postgres/
    71.4 GB  backups/
```

Read-only. One file, standard library only.

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ops/diskwatch          # or copy diskwatch.py
diskwatch                                   # / and your home (if it is a different filesystem)
diskwatch /var /data --warn 75 --crit 90
diskwatch /data --history /var/lib/diskwatch.jsonl            # run it from cron to get the forecast
diskwatch /data --top 10                                       # the 10 biggest items under /data
diskwatch --json
```

Cron example (hourly, mail only on problems):

```
0 * * * *  diskwatch /data --history /var/lib/diskwatch.jsonl || echo "disk problem on $(hostname)" | mail -s disk me@example.com
```

## How it decides

- **Percent used** is computed like `df` (reserved blocks are excluded), so numbers match what you are used to.
- **Inodes**: a disk can be "full" with plenty of space left when it runs out of inodes; they get their own thresholds
  (`--inode-warn`, `--inode-crit`).
- **Forecast** (`--history FILE`): every run appends one sample; the growth rate is a least-squares fit over the last
  14 days, and the level rises to `WARN` under `--warn-days` (default 14) and `CRIT` under `--crit-days` (default 3), even
  if the disk is only 60% full today. It needs at least three samples spread over six hours, and says so until it has them.
  The history file is kept small automatically.
- **`--top N`** adds up each item under a folder without following symlinks or crossing into other filesystems (like
  `du -x`) and stops after 30 seconds, marking the result as a lower bound.

Exit codes: `0` all fine, `1` a warning or critical level, `2` usage error.

## Limits

A straight-line forecast: a disk that fills in bursts (log storms, big downloads) can fill faster than predicted. Sizes
count allocated blocks, which can differ from `ls -l` for sparse files. It does not delete anything, ever.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [expirywatch](https://github.com/TPOALOS/toolbox/tree/main/ops/expirywatch) · [certwatch](https://github.com/TPOALOS/toolbox/tree/main/ops/certwatch) · [cronnext](https://github.com/TPOALOS/toolbox/tree/main/ops/cronnext) · [all tools](https://github.com/TPOALOS/toolbox)
