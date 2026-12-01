# tokcount

**How many tokens is this prompt, file or folder?** LLM context limits and bills are counted in tokens, and every model family
counts them a little differently. tokcount gives you an **offline estimate with a range**, tells you whether it fits a model's
context window, which files are eating your context, and what it will roughly cost.

No tokenizer download, no network call, nothing sent anywhere. One file, standard library only.

```
$ tokcount myproject --model big --top 3 --by-ext
about 48,210 tokens (likely range 40,978 to 60,262) in 37 file(s), 171,904 characters
context window big: 24.1% used, fits (151,790 tokens left)
input cost about 0.1446; with 2,000 output tokens about 0.1746
Biggest files:
      9,120  myproject/src/engine.py
      6,884  myproject/README.md
      4,310  myproject/src/cli.py
By extension:
     31,004  .py      22 file(s)
      9,870  .md      6 file(s)
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ai/tokcount          # or copy tokcount.py
tokcount prompt.txt
cat big.log | tokcount -                                     # stdin
tokcount src/ --top 10 --by-ext --exclude '*.lock'
tokcount src/ --budget 100000                                # exit 1 when over (a CI guard for prompt size)
tokcount src/ --model big --output-tokens 2000 --json
tokcount --example > ~/.config/tokcount/models.json          # then fill in your numbers
```

## Model sizes and prices: you provide them

Context windows and prices change often, so **none are built in**. Put the numbers from your provider's pricing page into a
JSON file (`~/.config/tokcount/models.json`, `$TOKCOUNT_MODELS`, or `--models-file`):

```json
{"models": {"big": {"context_window": 200000, "input_per_mtok": 3.0, "output_per_mtok": 15.0, "scale": 1.0}}}
```

`scale` lets you calibrate: if the provider's own counter says your text is 12% more tokens than tokcount's estimate, set `1.12`.
Costs use exact decimal arithmetic. Malformed files are rejected with a clear message (negative numbers, NaN, wrong types).

## How it estimates

The text is cut into words, numbers, whitespace and symbols and each is priced the way sub-word tokenizers behave: short words are
one token, long words split, digits come in chunks of about three, newlines and indentation cost, accented letters and CJK cost more
than plain ASCII, emoji cost extra. The result is reported with a **likely range** (about -15% to +25%) because tokenizers
disagree. Binary files, files over 5 MB, dependency folders and symlinks are skipped.

Exit codes: `0` fine, `1` over `--budget` or over the model's context window, `2` usage error.

## Limits

An estimate, not a count: use it to decide whether something fits and roughly what it costs, and use your provider's own token
counter when the exact number matters.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [cmdguard](https://github.com/TPOALOS/toolbox/tree/main/ai/cmdguard) · [mcpaudit](https://github.com/TPOALOS/toolbox/tree/main/ai/mcpaudit) · [injectscan](https://github.com/TPOALOS/toolbox/tree/main/ai/injectscan) · [all tools](https://github.com/TPOALOS/toolbox)
