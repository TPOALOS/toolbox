# symlinkcheck

**Find the symlinks in a tree that point somewhere they should not.** A symlink inside a project, upload folder, archive or container
context can quietly lead to `~/.ssh`, `/etc/shadow` or any file outside the tree, so tools that copy, serve, back up or delete it end up
touching things you never meant to include. symlinkcheck walks a directory tree without ever following a link and reports dangling links,
links escaping the scan root (absolute or `../` targets), loops, and links to sensitive locations, each with the risk and the fix.
It only reads link metadata, never file contents, so it is safe to point at an untrusted tree.

Real output on a synthetic tree (`proj` holds a link to `/etc/shadow`, a `../../shared` escape, a self-referencing `..` link, a two-link cycle,
a dangling link and one harmless relative link; run with `--fail-on medium`, which only changes the exit code):

```
$ symlinkcheck proj --fail-on medium
symlinkcheck: proj (10 entries, 7 symlinks, 8 findings)
HIGH   sensitive bin/pw -> /etc/shadow
       points at sensitive location /etc/shadow
       risk: The link points at a credential or system secret. Anything that follows it from this tree can read or overwrite that file.
       fix:  Remove the link; never place references to secrets inside shared or served trees.
MEDIUM loop      a -> b
       symlink cycle
       risk: The link points back at itself or one of its own parent directories; tools that follow links recurse until they fail.
       fix:  Delete the link.
MEDIUM loop      b -> a
       symlink cycle
       risk: The link points back at itself or one of its own parent directories; tools that follow links recurse until they fail.
       fix:  Delete the link.
MEDIUM escape    bin/out -> ../../shared
       target is outside the scan root
       risk: The link leads outside the scanned tree, so copying, archiving, serving or deleting this tree can read or touch files elsewhere.
       fix:  Replace it with a link or copy inside the tree, or exclude it when packaging.
MEDIUM escape    bin/pw -> /etc/shadow
       target is outside the scan root
       risk: The link leads outside the scanned tree, so copying, archiving, serving or deleting this tree can read or touch files elsewhere.
       fix:  Replace it with a link or copy inside the tree, or exclude it when packaging.
MEDIUM loop      lib/up -> ..
       points at itself or a parent directory
       risk: The link points back at itself or one of its own parent directories; tools that follow links recurse until they fail.
       fix:  Delete the link.
LOW    dangling  bin/pw -> /etc/shadow
       target does not exist
       risk: The link points at nothing. A program that trusts it may fail, or an attacker may later create the target and have it picked up.
       fix:  Delete the link or restore its target.
LOW    dangling  lib/old -> missing
       target does not exist
       risk: The link points at nothing. A program that trusts it may fail, or an attacker may later create the target and have it picked up.
       fix:  Delete the link or restore its target.
$ echo $?
1
```

One file, standard library only.

## What it reports

| Finding | Severity | Meaning |
|---|---|---|
| `sensitive` | high | target (resolved, or written in the link) is `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`, `/root`, a docker socket, `/proc/*/environ` and similar |
| `escape` | medium | the link resolves (or, if dangling, lexically points) outside the scan root, including via a chain of links |
| `loop` | medium | link cycle, or a directory link pointing at itself or one of its parents |
| `dangling` | low | target does not exist |

Directories reached through a link are never entered, so a loop or an escape cannot make the scan wander or run forever. Names and targets
are escaped before printing, so control characters cannot mess with your terminal.

## Usage

```bash
python3 symlinkcheck.py DIR
python3 symlinkcheck.py DIR --json
python3 symlinkcheck.py DIR --fail-on high      # only sensitive links fail the run
python3 symlinkcheck.py DIR --max-entries 50000 --max-depth 20 --home /home/someone
```

Exit codes: `0` clean (nothing at or above `--fail-on`, default `low`), `1` findings, `2` usage or input error (missing directory, bad option).

## Limits

- The sensitive-location list is a fixed set of well-known paths; it will not know about your own secrets. `--home` sets which home
  directory counts for the `~/` entries (default: the current user's).
- If the scan root itself is a symlink it is resolved first (reported as `root_resolved` in JSON).
- A link whose target changes between the scan and later use (race) is not detectable by a one-time scan.
- Hard links, bind mounts, mount points and Windows junctions are not examined; the walk does not stop at filesystem boundaries.
- Scans stop at `--max-entries` (default 200000) and `--max-depth` (default 64) and then say so; unreadable directories are counted, not reported as findings.
- Tested on macOS; Linux is covered by the CI workflow, not run by the author.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [sudoers-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sudoers-audit) · [listenwatch](https://github.com/TPOALOS/toolbox/tree/main/security/listenwatch) · [sshcfg-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshcfg-audit) · [all tools](https://github.com/TPOALOS/toolbox)
