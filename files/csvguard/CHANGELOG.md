# Changelog

## 1.0.0

First release.

- Detects spreadsheet formula injection: cells starting with = + - @ tab or CR, also behind quotes, spaces or invisible characters; DDE patterns; HYPERLINK, IMPORTXML, WEBSERVICE and similar functions
- Reports cell coordinates (A1 style, row, column, line); plain numbers such as -5 or +1.5 are not findings unless `--strict`
- `--sanitize OUT` writes a copy with a leading apostrophe on flagged cells, byte-for-byte otherwise; never overwrites; atomic write
- BOM and encoding handling (UTF-8/16/32 BOMs, Latin-1 fallback), size caps, `--json`; exit 0 clean, 1 findings, 2 input error
