# sudoers-audit

**Find the sudoers rule that quietly hands out root.** A sudoers file grows for years: a `NOPASSWD: ALL` added "just for the weekend", a
`/bin/cat /var/log/*` that lets `../../etc/shadow` through, `vim` or `find` allowed "for one task" (both can start a shell), an
`env_keep` that preserves `LD_PRELOAD`. sudoers-audit reads the files you point it at and lists these problems with a severity. It only
reads: it never runs `sudo` or `visudo`, never executes anything it finds in a file, and needs no root rights for files you can read.

```
$ cat sudoers.sample
Defaults env_keep += "LD_PRELOAD"
Defaults:deploy !authenticate
Cmnd_Alias EDIT = /usr/bin/vim, /bin/cat /var/log/*
ALL ALL=(ALL) ALL
carol ALL=(ALL) NOPASSWD: ALL
%ops ALL=(root) NOPASSWD: EDIT, !/bin/su
#include /tmp/extra

$ sudoers-audit --no-stat sudoers.sample
MEDIUM SECURE-PATH-MISSING      (global)  no 'Defaults secure_path'; commands matched by name use the caller's PATH
LOW    USE-PTY-MISSING          (global)  no 'Defaults use_pty'; without it a command can inject keystrokes into the user's terminal after sudo exits
INFO   LOGFILE-MISSING          (global)  no 'Defaults logfile' (sudo logs to syslog by default; a dedicated log file simplifies auditing)
HIGH   ENV-KEEP-RISK            sudoers.sample:1  env_keep preserves LD_PRELOAD from the caller; it can change what a root command loads or runs
HIGH   NO-AUTHENTICATE          sudoers.sample:2  !authenticate (scope :deploy) turns off password prompts: passwordless sudo
HIGH   FULL-ROOT-ALL-USERS      sudoers.sample:4  every user may run ALL commands as root
HIGH   NOPASSWD-ALL             sudoers.sample:5  carol may run ALL commands without a password (passwordless root)
HIGH   SHELL-ESCAPE-EDITOR      sudoers.sample:6  vim (/usr/bin/vim (via alias EDIT)) editors can run commands or open other files from inside the program, which gives a root shell. It is also passwordless.
HIGH   WILDCARD-ARGS            sudoers.sample:6  wildcard in arguments of /bin/cat /var/log/* (via alias EDIT): '*' matches any text including spaces, '/' and '..', so extra options or other paths can be appended
LOW    NEGATED-CMD              sudoers.sample:6  negated command /bin/su: deny-lists are easy to bypass (copy or rename the binary, use a symlink, or call it through another allowed program)
LOW    SHELL-ESCAPE-FILE-READ   sudoers.sample:6  cat (/bin/cat /var/log/* (via alias EDIT)) can read any file, such as /etc/shadow, when path arguments are not fixed. It is also passwordless.
HIGH   INCLUDE-USER-WRITABLE    sudoers.sample:7  include path /tmp/extra is in a location ordinary users can usually write to
INFO   INCLUDE                  sudoers.sample:7  include of /tmp/extra (not followed; use --follow-includes)
1 file(s) audited; 13 finding(s): 7 high, 1 medium, 3 low, 2 info
$ echo $?
1
```

One file, standard library only, Python 3.9 or newer.

## Usage

```
sudoers-audit                                  # /etc/sudoers, if readable
sudoers-audit /etc/sudoers --dir /etc/sudoers.d
sudoers-audit --json --fail-on high ./sudoers.copy
cat sudoers | sudoers-audit --no-stat -        # read stdin
```

| Option | Meaning |
|---|---|
| `PATH...` | sudoers files; `-` reads stdin. With no path and no `--dir`, `/etc/sudoers` is used if it is readable |
| `--dir DIR` | audit a `sudoers.d` style directory (repeatable); names with `.` or ending in `~` are reported as ignored by sudo |
| `--follow-includes` | also audit files named by `#include` / `@include` / `#includedir` (depth 5, 200 files at most) |
| `--no-stat` | skip file mode and owner checks and the on-disk check of command paths (use this for copies of a file) |
| `--fail-on SEV` | lowest severity that gives exit code 1 (`info`, `low`, `medium`, `high`; default `low`) |
| `--min-severity SEV` | hide findings below this severity |
| `--defaults-check auto|yes|no` | check for missing `use_pty`, `logfile`, `secure_path`; `auto` does it only when a main file (not just `--dir` fragments) is audited |
| `--max-size N` | bytes read per file (default 1 MiB; larger files are skipped and reported) |
| `--json` | machine-readable output: `files`, `findings` (`file`, `line`, `severity`, `id`, `message`), `summary`, `errors` |

## What it checks

- `NOPASSWD: ALL`, `!authenticate`, `exempt_group`, never-expiring `timestamp_timeout`
- `ALL=(ALL) ALL` for everyone (high), non-standard groups (medium), single users (low); `sudo`, `wheel`, `admin` groups and `root` are info or ignored
- wildcards in command paths and arguments (`*` also matches `/`, spaces and `..`), directory entries like `/usr/local/bin/`, relative command names, `!negated` commands
- command files or their parent directories that are world-writable, group-writable, or not owned by root (when the file exists on this host), and commands under `/tmp`, `/home` and similar
- programs that can start a shell or run other programs or read and write arbitrary files: shells, editors, pagers, interpreters, `find`, `env`, `tar`, `git`, `cp`, `cat` and more; described defensively, with lower severity when the arguments are fully fixed
- `Defaults`: `!env_reset`, risky `env_keep` variables (`LD_*`, `PATH`, `BASH_ENV`, `PYTHONPATH`, ...), `setenv` / `SETENV:`, relative `secure_path`, `!use_pty`, missing `use_pty` / `logfile` / `secure_path`
- includes (including ones in user-writable places), file mode and owner (expected `0440`, root), directory writability
- syntax oddities: line continuations, unbalanced quotes or parentheses, stray commas, CRLF line endings, control and non-ASCII characters, over-long lines, undefined, unused, redefined, cyclic or badly named aliases

Aliases (`User_Alias`, `Runas_Alias`, `Host_Alias`, `Cmnd_Alias`, also nested) are resolved, so a finding inside an alias is reported at the rule that uses it.

## Exit codes

`0` nothing at or above `--fail-on`; `1` findings at or above it; `2` usage error, or a requested input could not be used (missing, binary, too large, not a regular file) and there were no findings.

## Limits

- It is a linter, not a policy engine: it does not evaluate who really can run what, does not expand group membership, netgroups or hosts, and ignores `Defaults` scope when judging risk (it reports scoped entries with the scope in the message).
- The shell-escape table is a list of well known program names matched by file name. A renamed copy, a wrapper script or a program not on the list is not caught, and a listed program is reported even when a `NOEXEC` tag makes it harder to abuse (the message notes it).
- It does not parse the full sudoers grammar. Rules with an unusual layout (for example a tag written as `NOPASSWD : ALL`) may be reported as syntax errors, and digest, `Defaults` option names or runas groups are only partly interpreted. It does not replace `visudo -c`.
- Missing-`Defaults` findings depend on your sudo version (`use_pty` became the default in 1.9.14; logging goes to syslog by default).
- File checks look at the file as seen by the user running the tool; they are meaningless for copies, hence `--no-stat`. Include targets with `%h` are skipped.
- It cannot see rules that come from LDAP or other sudoers sources, or `sudo -l` output.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [listenwatch](https://github.com/TPOALOS/toolbox/tree/main/security/listenwatch) · [sshcfg-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshcfg-audit) · [sshkey-audit](https://github.com/TPOALOS/toolbox/tree/main/security/sshkey-audit) · [all tools](https://github.com/TPOALOS/toolbox)
