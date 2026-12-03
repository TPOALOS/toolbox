# quotecheck

**Are the quotes in an AI answer really in the sources?**

Language models quote the documents they were given, and sometimes quote words that are not there, or change a word that
changes the meaning. quotecheck takes each passage in quotation marks from an answer and looks for it in your source files.

One file, standard library only. Nothing is sent anywhere.

```
$ quotecheck answer.md -s report.txt
found    “the bridge would be closed for repairs until the end of March”  (report.txt:3)
MISSING  “ferries will carry the passengers instead”  (report.txt:4)
         closest: ferries would carry passengers instead  (73% alike)
MISSING  “trains will run every ten minutes on weekdays”
3 quote(s): 1 found, 0 nearly, 2 missing
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ai/quotecheck          # or copy quotecheck.py
quotecheck answer.md -s report.pdf.txt -s notes/                 # files or folders of text
pbpaste | quotecheck - -s sources/ --json
quotecheck answer.md -s sources/ --strict                         # exit 1 also when a quote is only nearly there
```

## How it decides

- **Quotes** are passages in `"..."`, `“...”`, `«...»`, `„...“` or `'...'`, and lines that start with `> `, with at least four words
  (`--min-words`). Consecutive `> ` lines are one quote.
- **Found** means word for word. Capital letters, punctuation, line breaks and accents do not count, so a quote that spans two lines
  of the source, or writes İSTANBUL for İstanbul, is still found.
- **Nearly** means a passage of the same length is at least 85% alike (`--threshold`): usually a changed word, which can change the
  meaning. The closest passage is shown so you can compare.
- **Missing** means nothing alike enough. The closest passage, if any, is shown.

Sources are text: `.txt`, `.md`, `.html` (tags removed), `.csv`, `.json`, subtitles and the like. Turn a PDF into text first, for
example with `pdftotext`.

It checks quotes only. A sentence without quotation marks that misstates the source is not caught, and a quote that is found can
still be used out of its context.

Exit codes: 0 every quote found, 1 a quote missing (or only nearly found, with `--strict`), 2 usage error.

MIT licensed.
