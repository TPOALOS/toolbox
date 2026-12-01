# Changelog

## 1.0.0

First release.

- Plain-text double-entry ledger format with `include`, price directives, balance assertions and budgets
- Exact `Decimal` arithmetic, multi-currency with historical exchange rates (never uses a future rate)
- Bank CSV import: delimiter, header, column, date-format, decimal-mark and encoding detection (including
  Turkish `cp1254` statements), stable duplicate detection, rule-based categorisation
- Reports: balances, income statement, cashflow, net worth, budgets, top merchants
- Recurring-charge detection with price-change alerts, anomaly and duplicate-charge detection
- Financial health ratios and a straight-line liquid-asset forecast
- Loan schedules, extra-payment comparison, affordability, compound growth and independence projections
- Self-contained HTML report with inline SVG charts (no scripts, no network)
- `fmt`, `export` (CSV, formula-injection safe), JSON output on every reporting command
