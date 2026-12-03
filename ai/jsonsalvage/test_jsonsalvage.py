import io
import json
import unittest

import jsonsalvage as js


def fix(text):
    return js.salvage(text)


class SalvageTests(unittest.TestCase):
    def test_plain_json_is_left_alone(self):
        self.assertEqual(fix('{"a": [1, 2], "b": "x, }"}'), ({"a": [1, 2], "b": "x, }"}, []))

    def test_fences_and_words_around(self):
        text = 'Sure! Here is the data:\n```json\n{"name": "Ada", "age": 36}\n```\nLet me know.'
        self.assertEqual(fix(text)[0], {"name": "Ada", "age": 36})
        self.assertEqual(fix('The answer is {"ok": true}. Hope it helps!')[0], {"ok": True})
        self.assertEqual(fix('result: [1, 2, 3] done')[0], [1, 2, 3])

    def test_common_mistakes(self):
        v, fixes = fix("{name: 'Ada', 'tags': ['a', 'b',], active: True, score: None, // a comment\n note: \"it's\" /* x */,}")
        self.assertEqual(v, {"name": "Ada", "tags": ["a", "b"], "active": True, "score": None, "note": "it's"})
        for f in ["comments", "keys without quotes", "single quotes", "trailing commas", "Python or JavaScript literals"]:
            self.assertIn(f, fixes)

    def test_strings_are_never_changed(self):
        v, _ = fix("{'text': 'True // not a comment, None', 'q': 'say \"hi\"', 'it': 'it\\'s'}")
        self.assertEqual(v, {"text": "True // not a comment, None", "q": 'say "hi"', "it": "it's"})

    def test_cut_off_answers_are_closed(self):
        v, fixes = fix('{"items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b')
        self.assertEqual(v, {"items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]})
        self.assertTrue(any(f.startswith("cut off") for f in fixes))
        self.assertEqual(fix('{"a": 1, "b":')[0], {"a": 1, "b": None})
        self.assertEqual(fix('[1, 2,')[0], [1, 2])

    def test_the_largest_value_wins(self):
        self.assertEqual(fix('see [1] and {"a": {"b": [2]}}')[0], {"a": {"b": [2]}})

    def test_nothing_to_salvage(self):
        for t in ["", "no json here", "{{{{ :::"]:
            with self.assertRaises(ValueError, msg=t):
                fix(t)


class CheckTests(unittest.TestCase):
    V = {"name": "Ada", "items": [{"id": 1, "price": 2.5}, {"id": "2"}], "ok": True, "n": 3}

    def test_fields_and_types(self):
        self.assertEqual(js.check(self.V, ["name:string", "ok:boolean", "n:integer", "n:number", "items:array"]), [])
        self.assertEqual(js.check(self.V, ["items[].id:integer"]), ["$.items[1].id is a string, not integer"])
        self.assertEqual(js.check(self.V, ["items[].price"]), ["$.items[1].price is missing"])
        self.assertEqual(js.check(self.V, ["ok:number"]), ["$.ok is a boolean, not number"])
        self.assertEqual(js.check(self.V, ["name[].x"]), ["$.name is a string, not an array"])
        self.assertEqual(js.check(self.V, ["meta.score"]), ["$.meta is missing"])
        with self.assertRaises(ValueError):
            js.check(self.V, ["n:float"])


class CliTests(unittest.TestCase):
    def run_cli(self, args, text):
        out = io.StringIO()
        return js.main(args, stdin=io.StringIO(text), out=out), out.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(["--compact"], 'x {"a": 1} y'), (0, '{"a":1}\n'))
        self.assertEqual(self.run_cli(["--compact", "--strict"], "{a: 1}")[0], 1)
        self.assertEqual(self.run_cli([], "nothing")[0], 1)
        self.assertEqual(self.run_cli(["--require", "a,b"], '{"a": 1}')[0], 1)
        self.assertEqual(self.run_cli(["--require", "a:integer"], '{"a": 1}')[0], 0)
        self.assertEqual(self.run_cli(["--require", "a:nope"], '{"a": 1}')[0], 2)

    def test_output_is_valid_json(self):
        code, text = self.run_cli([], "```\n{'ü': 'ğ',}\n```")
        self.assertEqual((code, json.loads(text)), (0, {"ü": "ğ"}))


if __name__ == "__main__":
    unittest.main()
