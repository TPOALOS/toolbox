# trojansrc

**Check that the code you review is the code that runs.** "Trojan Source" attacks hide in plain sight: Unicode bidirectional control
characters make a comment look like code (or the reverse), zero-width characters make two identifiers look identical, and a Cyrillic `a`
makes `password` a different variable. A diff can look perfectly innocent. trojansrc scans source files and reports each suspicious
character as `file:line:col` with its Unicode name. It is for reviewers and CI and targets **source-code integrity**; it is not a prompt-injection
or general text scanner. It only reads files: it never writes, executes or follows symlinks.

```
$ trojansrc access.js --fix-preview      # lines cut at 150 columns here
access.js:2:29: HIGH bidi-control U+202E RIGHT-TO-LEFT OVERRIDE [comment] bidirectional control (RLO) in comment can make code display in a different 
    | if (access != 'user') {  // \u202e \u2066check if admin\u2069 \u2066
access.js:2:29: HIGH bidi-unterminated U+202E RIGHT-TO-LEFT OVERRIDE [comment] bidi control opened here is not closed on the same line; it can affect 
access.js:2:29: HIGH visual-order U+202E RIGHT-TO-LEFT OVERRIDE [comment] line contains bidi controls inside a comment; displayed order can differ fro
access.js:2:31: HIGH bidi-control U+2066 LEFT-TO-RIGHT ISOLATE [comment] bidirectional control (LRI) in comment can make code display in a different o
access.js:2:46: HIGH bidi-control U+2069 POP DIRECTIONAL ISOLATE [comment] bidirectional control (PDI) in comment can make code display in a different
access.js:2:48: HIGH bidi-control U+2066 LEFT-TO-RIGHT ISOLATE [comment] bidirectional control (LRI) in comment can make code display in a different o
access.js:2:48: HIGH bidi-unterminated U+2066 LEFT-TO-RIGHT ISOLATE [comment] bidi control opened here is not closed on the same line; it can affect t
access.js:5:7: HIGH invisible-char U+200B ZERO WIDTH SPACE [code] invisible character in code next to identifier characters
    | var is\u200badmin = false;
access.js:6:6: HIGH homoglyph U+0430 CYRILLIC SMALL LETTER A [code] identifier mixes Latin with look-alike letters (U+0430 looks like 'a')
    | var p\u0430ssword = 'x';
1 file(s) scanned, 0 skipped, 9 finding(s)
```

`--fix-preview` shows the line with hidden characters as visible escapes (`\u202e`); it does not modify the file.

One file, standard library only (`unicodedata` supplies the names).

## Usage

```
trojansrc PATH [PATH ...] [--ignore-ext EXT] [--min-severity low|medium|high] [--fix-preview] [--max-bytes N] [--json]
```

Directories are walked recursively (`.git`, `.hg`, `.svn` and symlinks are skipped). `-` reads stdin. Files over `--max-bytes` (default 2 MiB),
files that look binary and files that are not valid UTF-8 are skipped and listed as `skipped`. Positions are 1-based; the column counts characters.

Exit codes: `0` no findings, `1` findings, `2` usage or input error (missing path, bad option).

## Use it in CI

GitHub Actions, failing the job when anything at or above `medium` is found (documentation and generated files are ignored):

```yaml
name: trojansrc
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python trojansrc.py . --ignore-ext md,txt,svg --min-severity medium
```

Any CI works the same way: run it and let the exit code `1` fail the step. Use `--json` to feed a report to other tools, and `--fix-preview`
to make the log readable.

## What it reports

| Code | Severity | Meaning |
|---|---|---|
| `bidi-control` | high | U+202A to U+202E and U+2066 to U+2069 (embeddings, overrides, isolates) |
| `bidi-unterminated` | high | a bidi opener not closed on the same line |
| `visual-order` | high | bidi controls inside a string or comment, where displayed order can differ from logical order |
| `bidi-mark` | medium | U+200E, U+200F, U+061C directional marks |
| `invisible-char` | high/medium/low | zero-width and other invisible characters (U+200B-200D, U+2060, soft hyphen, tag characters, ...); high in code or next to identifier characters |
| `bom-midfile` | high | U+FEFF anywhere except the very first character |
| `nul-byte` | high | NUL inside a text file |
| `control-char` / `unicode-linebreak` | medium | ESC, backspace, other C0/C1 controls, U+2028/2029/0085 |
| `homoglyph` | high in code, medium in strings/comments | Cyrillic or Greek letters that look Latin mixed into an otherwise Latin identifier |
| `mixed-script` | same | identifier mixing Latin with another script (Japanese kana/kanji/hangul together are treated as one script) |
| `lookalike-identifier` | medium | identifier made only of Cyrillic/Greek look-alike letters, in code |

Context (`code`, `string`, `comment`) comes from a rough per-line scan that knows `//`, `#`, `--`, `/* */` and quotes.

## Limits

- Context detection is a heuristic, not a parser for each language: strings spanning lines, heredocs, raw strings or `#` inside strings
  can be misclassified. It affects severity and the `visual-order` finding, not whether a character is reported.
- The look-alike table is hand-picked (common Cyrillic and Greek letters), not the full Unicode confusables list. Other scripts, fullwidth
  forms and look-alikes inside a word written entirely in one non-Latin script are not flagged, and ordinary non-ASCII text in comments or
  strings is not reported.
- A file that is not valid UTF-8 is skipped, so an attacker who can make a file invalid UTF-8 hides it from this tool; the skip list shows it.
  Files over `--max-bytes` and binary files are skipped for the same reason.
- It does not understand what an identifier means: it cannot tell that two different ASCII names are confusing (`l` and `1`).
- Findings are about characters. It does not judge whether the code around them is malicious.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [zipcheck](https://github.com/TPOALOS/toolbox/tree/main/files/zipcheck) · [csvguard](https://github.com/TPOALOS/toolbox/tree/main/files/csvguard) · [all tools](https://github.com/TPOALOS/toolbox)
