# Changelog

## 1.0.0

First release.

- Finds bidirectional control characters, invisible characters, NUL and control characters, mid-file byte-order marks, homoglyph and mixed-script identifiers
- Reports file:line:col with Unicode code point names; `--fix-preview` shows the line with hidden characters as visible escapes (read-only)
- Skips `.git`, symlinks, binary and oversized files; `--ignore-ext`, `--min-severity`, `--json`
