# Changelog

## 1.0.0

First release.

- Finds JSON in code fences or between sentences; the largest value wins
- Repairs trailing commas, comments, single quotes, keys without quotes, Python and JavaScript literals, line breaks in strings
  and answers that were cut off; never changes the content of a string
- `--require` checks fields and types, also in every element of an array; `--strict` fails on any repair
