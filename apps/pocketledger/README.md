# pocketledger

A private, local, dependency-free personal finance ledger for the command line.

Import your bank's CSV, categorise it with simple rules, and get budgets, net worth, subscription
detection, anomaly alerts, loan maths and a shareable HTML report. Your data is one plain text file you
own. Nothing is uploaded, nothing needs an account, and there is nothing to install except Python.

```
$ pocketledger subs
Merchant          Every    Kind        Typical    Per year  Next        Status
----------------  -------  --------  ---------  ----------  ----------  ------
Landlord          monthly  fixed     14,500.00  173,985.71  2026-11-03  active
Fitness Club      monthly  fixed        899.00   10,787.11  2026-11-08  active
Electric Company  monthly  variable     699.02    8,387.49  2026-11-12  active
Netflix           monthly  fixed        149.99    1,799.73  2026-11-08  active
Spotify           monthly  fixed         59.99      719.82  2026-11-08  active

Price change: Netflix went from 149.99 to 189.99 on 2026-08-08
```

A sample report built from synthetic data is in [docs/sample-report.html](docs/sample-report.html).

## Why

- **Private.** Pure standard library, no network access, no telemetry, no cloud. The HTML report is a
  single file with no scripts and a strict Content-Security-Policy.
- **Exact.** Every amount is a `Decimal`. No floating point touches your money.
- **Works with any bank.** The importer detects delimiter, header, columns, date format, decimal mark
  (`1.234,56` and `1,234.56`) and encoding (UTF-8, Windows-1254, Windows-1252, Latin-1).
- **Safe by default.** Imports are a preview until you pass `--append`, writes are atomic, and the previous
  file is kept as `.bak`. Re-importing the same statement adds nothing.
- **Honest.** Reports state their assumptions. Nothing here is financial advice.

## Install

Python 3.9 or newer.

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=apps/pocketledger
```

or run it straight from a clone with `python -m pocketledger`.

## Five-minute tour

```bash
pocketledger demo try-it          # synthetic data for a fictional person
cd try-it
export POCKETLEDGER_FILE=main.ledger
pocketledger --today 2026-10-31 check
pocketledger --today 2026-10-31 balance
pocketledger --today 2026-10-31 budget
pocketledger --today 2026-10-31 anomalies
pocketledger --today 2026-10-31 report -o report.html
```

Start your own:

```bash
pocketledger init my-money --currency EUR
pocketledger -f my-money/main.ledger import bank.csv --account Assets:Bank:Checking   # preview
pocketledger -f my-money/main.ledger import bank.csv --account Assets:Bank:Checking \
    --rules my-money/rules.txt --assert-balance --append
```

## The ledger file

```
option "reporting_currency" "TRY"

2026-01-01 open Assets:Bank:Checking TRY
2026-01-01 open Equity:Opening TRY
2026-01-01 price USD 32.50 TRY
budget Expenses:Groceries 6000 TRY monthly

2026-01-05 * "Migros" "weekly shopping" #food
  Expenses:Groceries     540.20 TRY
  Assets:Bank:Checking                      ; amount left out: it balances the entry

2026-01-06 * "Buy dollars"
  Assets:Invest:USD      100.00 USD @ 32.50 TRY
  Assets:Bank:Checking

2026-02-01 balance Assets:Bank:Checking 12500.00 TRY
```

- Accounts start with `Assets`, `Liabilities`, `Equity`, `Income` or `Expenses`.
- Income is negative on the income account (money flows out of it), expenses are positive.
- One quoted string is the payee, two are payee and narration. `*` is cleared, `!` needs review (the
  importer flags uncategorised rows with `!`).
- `balance` assertions are checked at the **start** of that day, so they catch typos and missed entries.
- `include "other.ledger"` works for files inside the ledger's own directory (symlinks pointing outside
  are refused).

`pocketledger check` validates everything: unbalanced entries, unopened or closed accounts, wrong
balance assertions, currency restrictions, future-dated entries, accidental duplicates.

## Categorisation rules

```
# first matching rule wins; matching ignores case, accents and the Turkish dotless i
/migros|bim|a101/           => Expenses:Groceries
/netflix|spotify/           => Expenses:Subscriptions   payee="Streaming"
/salary|maaş/ amount>0      => Income:Salary            #work
/atm/ amount<=-500          => Expenses:Cash
```

`pocketledger rules suggest` learns rules from entries you already categorised.
`pocketledger rules uncategorized` lists the merchants still waiting for a rule.
`pocketledger rules test "MAAŞ ÖDEMESİ" --rules rules.txt --amount 100` shows what would match.

## Commands

| Command | What it does |
|---|---|
| `init`, `demo` | starter ledger, or synthetic example data |
| `check` | validate the ledger |
| `balance`, `register` | account tree with net worth, posting list with running balance |
| `income`, `cashflow`, `networth`, `top` | statements and trends |
| `budget [--strict]` | budget vs actual, pace projection, spending with no budget |
| `subs` | recurring charges: subscriptions and regular bills, yearly cost, next date, price changes |
| `anomalies` | unusual amounts, first-time large merchants, duplicate charges, price increases |
| `health`, `forecast` | savings rate, months of cover, liabilities ratio, straight-line projection |
| `import`, `rules` | bank CSV import and categorisation rules |
| `report` | self-contained HTML report |
| `loan`, `afford`, `grow`, `fire` | loan schedule and extra payments, loan size a payment supports, compound growth, years to independence |
| `fmt`, `export` | canonical ledger text, CSV of all postings |

Global options work before or after the command: `-f FILE` (or `$POCKETLEDGER_FILE`), `--currency`,
`--today YYYY-MM-DD`, `--json`.

## How the numbers are produced

- **Currency conversion** uses the `price` in force on the transaction date, never a later one. Amounts
  with no known rate are excluded and listed, not guessed.
- **Recurring charges** are groups of the same merchant whose gaps cluster around a weekly, biweekly,
  monthly, quarterly or yearly period. Stable amounts are `fixed` (subscription-like), varying amounts
  are `variable` (bill-like). A price change is reported only if it happened in the last 120 days.
- **Anomalies** compare an amount against the same category's history with a robust median/MAD score,
  skip merchants you visit constantly, and need at least six earlier samples.
- **Forecast** extends the average of the last complete months in a straight line. It is a planning aid,
  not a prediction.
- **Loans** round interest to the currency's minor unit each period, like a lender; the final payment
  absorbs rounding drift.

## Limits

- No investment performance tracking (lots, cost basis, tax lots). Holdings can be tracked at value with
  `price` lines.
- Bank CSV formats vary; if detection is wrong, `--save-profile` writes the guess so you can edit it.
  Ambiguous `dd/mm` vs `mm/dd` dates are flagged.
- Heuristics (recurring, anomalies, health notes) can be wrong. They point at things to look at.

## Security notes

- Statement text is escaped when written to the ledger, so a hostile description cannot inject entries.
- `export` neutralises spreadsheet formula injection (`=`, `+`, `-`, `@` prefixes in text columns).
- The report escapes all user text and ships with `default-src 'none'`.
- No network code exists anywhere in the package.

## Tests

```bash
python -m unittest -v
```

All test data is synthetic.

## License

MIT. pocketledger is a bookkeeping and planning aid, not tax, legal or investment advice.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [hostguard](https://github.com/TPOALOS/hostguard) · [portlens](https://github.com/TPOALOS/toolbox/tree/main/apps/portlens) · [pcaplens](https://github.com/TPOALOS/toolbox/tree/main/apps/pcaplens) · [all tools](https://github.com/TPOALOS/toolbox)
