# jsonsalvage

**Get valid JSON out of what a language model answered.**

You asked for JSON, and got it inside a code fence, after "Sure! Here you go:", with a trailing comma, `True` instead of `true`,
a comment, keys without quotes, or cut off in the middle because the model ran out of tokens. jsonsalvage finds the JSON, repairs
these mistakes, tells you which repairs it made, and checks that the fields you need are there.

One file, standard library only. Nothing is sent anywhere.

```
$ jsonsalvage answer.txt --require name:string,skills:array,age:integer
jsonsalvage: repaired comments, cut off: closed 1 bracket(s), keys without quotes, trailing commas, ...
jsonsalvage: $.age is missing
{
  "name": "Ada",
  "skills": ["math", "code"],
  "active": true,
  "notes": "she wrote the first program"
}
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ai/jsonsalvage          # or copy jsonsalvage.py
jsonsalvage answer.txt > data.json
llm-cli "..." | jsonsalvage --compact                           # any command that prints the answer
jsonsalvage answer.txt --require 'items[].id:integer' --require meta.total:number
jsonsalvage answer.txt --strict                                 # exit 1 when anything had to be repaired
```

In Python, `jsonsalvage.salvage(text)` returns `(value, repairs)` and `jsonsalvage.check(value, ["items[].id:integer"])` the
problems.

## What it repairs

| Mistake | Example |
|---|---|
| text and code fences around the JSON | `Sure! ```json {...} ``` Hope it helps` |
| trailing commas | `[1, 2,]` |
| comments | `// ...`, `/* ... */`, `# ...` |
| single quotes, keys without quotes | `{name: 'Ada'}` |
| Python and JavaScript literals | `True`, `False`, `None`, `NaN`, `undefined` |
| line breaks inside strings | a raw newline in `"..."` |
| answers that were cut off | open strings and brackets are closed |

The content of strings is never changed. Repairs are a best guess: a cut-off answer misses whatever the model did not write, so check
the fields that matter with `--require`, or use `--strict` where a repaired answer should be asked again.

Types for `--require`: `string`, `number`, `integer`, `boolean`, `array`, `object`, `null`.

Exit codes: 0 valid JSON printed, 1 no JSON found, or a required field missing, 2 usage error.

MIT licensed.
