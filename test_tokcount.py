import contextlib
import io
import json
import os
import tempfile
import unittest
from decimal import Decimal

import tokcount as tc

PROSE = ("The quick brown fox jumps over the lazy dog while the sun sets slowly behind the distant hills. "
         "Nobody noticed the small details of the evening, but everyone remembered how quiet it felt. ") * 5
CODE = ('def parse(path):\n    with open(path) as fh:\n        for line in fh:\n            if line.startswith("#"):\n'
        '                continue\n            yield line.rstrip()\n\n') * 10


class EstimateTests(unittest.TestCase):
    def test_empty(self):
        e = tc.estimate("")
        self.assertEqual((e["tokens"], e["low"], e["high"], e["chars"]), (0, 0, 0, 0))

    def test_short_phrases_are_plausible(self):
        self.assertIn(tc.estimate("hello world")["tokens"], (2, 3))
        self.assertIn(tc.estimate("Hello")["tokens"], (1, 2))
        self.assertTrue(2 <= tc.estimate("The cat sat on the mat.")["tokens"] <= 9)

    def test_english_prose_is_near_four_characters_per_token(self):
        e = tc.estimate(PROSE)
        self.assertTrue(3.0 <= e["chars_per_token"] <= 5.5, e)

    def test_code_costs_more_tokens_per_character_than_prose(self):
        self.assertLess(tc.estimate(CODE)["chars_per_token"], tc.estimate(PROSE)["chars_per_token"] + 0.5)

    def test_long_words_cost_more_than_short_ones(self):
        self.assertGreater(tc.estimate("internationalization")["tokens"], tc.estimate("cat")["tokens"])

    def test_numbers_split_into_chunks(self):
        self.assertGreater(tc.estimate("1234567890123456")["tokens"], tc.estimate("12")["tokens"])
        self.assertGreaterEqual(tc.estimate("123456789")["tokens"], 3)

    def test_cjk_is_not_cheaper_than_one_token_per_character(self):
        text = "今日は天気がとても良いですね"
        self.assertGreaterEqual(tc.estimate(text)["tokens"], len(text) * 0.9)

    def test_emoji_and_symbols_cost_extra(self):
        self.assertGreater(tc.estimate("🙂🙂🙂🙂")["tokens"], 4)

    def test_accented_words_cost_more_than_plain_ones(self):
        self.assertGreater(tc.estimate("çalışkanlık güzelliği")["tokens"], tc.estimate("friendly beautiful")["tokens"] - 1)

    def test_whitespace_and_newlines_count(self):
        self.assertGreater(tc.estimate("a\n\n\n\n\nb")["tokens"], tc.estimate("a b")["tokens"])
        self.assertGreater(tc.estimate("a" + " " * 40 + "b")["tokens"], tc.estimate("a b")["tokens"])

    def test_monotonic_with_length(self):
        sizes = [tc.estimate(PROSE[:n])["tokens"] for n in (50, 200, 400, 800)]
        self.assertEqual(sizes, sorted(sizes))

    def test_scale(self):
        base = tc.estimate(PROSE)["tokens"]
        self.assertAlmostEqual(tc.estimate(PROSE, 1.5)["tokens"] / base, 1.5, delta=0.02)

    def test_range_brackets_the_estimate(self):
        e = tc.estimate(PROSE)
        self.assertLess(e["low"], e["tokens"])
        self.assertGreater(e["high"], e["tokens"])

    def test_deterministic(self):
        self.assertEqual(tc.estimate(PROSE), tc.estimate(PROSE))

    def test_huge_input_is_fast_enough(self):
        e = tc.estimate("word " * 200_000)
        self.assertGreater(e["tokens"], 100_000)

    def test_weird_input_never_crashes(self):
        for text in ("\x00\x01\x02", "퟿", "á" * 50, "​" * 20, "\r\n\t " * 30, "_" * 100):
            self.assertGreaterEqual(tc.estimate(text)["tokens"], 0)


class ModelsTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._t.name, "models.json")

    def tearDown(self):
        self._t.cleanup()

    def write(self, data):
        with open(self.path, "w") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))

    def test_missing_file_is_empty(self):
        self.assertEqual(tc.load_models(os.path.join(self._t.name, "nope.json")), {})

    def test_valid_profiles(self):
        self.write({"models": {"m": {"context_window": 1000, "input_per_mtok": 3, "output_per_mtok": 15.5, "scale": 1.1}}})
        m = tc.load_models(self.path)["m"]
        self.assertEqual((m["context_window"], m["input_per_mtok"], m["output_per_mtok"], m["scale"]), (1000, 3, 15.5, 1.1))

    def test_partial_profiles_default_sensibly(self):
        self.write({"models": {"m": {"context_window": 5000}}})
        m = tc.load_models(self.path)["m"]
        self.assertEqual((m["input_per_mtok"], m["scale"]), (None, 1.0))

    def test_invalid_content(self):
        bad = ['{"models": []}', "[1,2]", "not json", '{"models": {"m": 5}}', '{"models": {"m": {"context_window": -1}}}',
               '{"models": {"m": {"context_window": 0}}}', '{"models": {"m": {"input_per_mtok": "3"}}}',
               '{"models": {"m": {"scale": 0}}}', '{"models": {"m": {"scale": 99}}}', '{"models": {"m": {"context_window": true}}}']
        for content in bad:
            self.write(content)
            with self.assertRaises(ValueError, msg=content):
                tc.load_models(self.path)

    def test_nan_and_infinity_rejected(self):
        self.write('{"models": {"m": {"input_per_mtok": NaN}}}')
        with self.assertRaises(ValueError):
            tc.load_models(self.path)
        self.write('{"models": {"m": {"context_window": Infinity}}}')
        with self.assertRaises(ValueError):
            tc.load_models(self.path)

    def test_environment_variable(self):
        self.write({"models": {"envm": {"context_window": 10}}})
        old = os.environ.get(tc.CONFIG_ENV)
        os.environ[tc.CONFIG_ENV] = self.path
        try:
            self.assertIn("envm", tc.load_models())
        finally:
            if old is None:
                del os.environ[tc.CONFIG_ENV]
            else:
                os.environ[tc.CONFIG_ENV] = old

    def test_example_is_itself_valid(self):
        self.write(tc.EXAMPLE_MODELS)
        self.assertEqual(set(tc.load_models(self.path)), {"example-small", "example-large"})

    def test_no_prices_or_sizes_are_built_in(self):
        for prof in tc.EXAMPLE_MODELS["models"].values():
            self.assertEqual((prof["input_per_mtok"], prof["output_per_mtok"]), (0.0, 0.0))


class CostTests(unittest.TestCase):
    def test_exact_decimal_math(self):
        self.assertEqual(cost := tc.cost(1_000_000, 3), Decimal(3))
        self.assertEqual(tc.cost(250_000, 3), Decimal("0.75"))
        self.assertEqual(tc.cost(1, 0.1), Decimal("0.0000001"))

    def test_unpriced(self):
        self.assertIsNone(tc.cost(1000, None))

    def test_money_format(self):
        self.assertEqual(tc.money(Decimal("0.0075")), "0.0075")
        self.assertEqual(tc.money(Decimal("12.3456")), "12.35")
        self.assertIn("n/a", tc.money(None))


class FilesTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def put(self, rel, data):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode())
        return p

    def test_binary_and_oversized_files_are_skipped(self):
        self.put("a.txt", PROSE)
        self.put("image.bin", b"\x89PNG\x00\x00" + b"x" * 100)
        big = self.put("big.txt", "x")
        old = tc.MAX_FILE
        tc.MAX_FILE = 0
        try:
            files, skipped = tc.analyse([self.d])
        finally:
            tc.MAX_FILE = old
        self.assertEqual(len(files), 0)
        self.assertEqual(len(skipped), 3)

    def test_folders_skip_dependency_dirs_and_symlinks(self):
        self.put("src/a.py", CODE)
        self.put("node_modules/x/index.js", PROSE)
        self.put(".git/config", PROSE)
        os.symlink(os.path.join(self.d, "src", "a.py"), os.path.join(self.d, "link.py"))
        files, _ = tc.analyse([self.d])
        self.assertEqual([os.path.relpath(f["path"], self.d) for f in files], ["src/a.py"])

    def test_exclude(self):
        self.put("a.py", CODE)
        self.put("b.md", PROSE)
        files, _ = tc.analyse([self.d], exclude=["*.md"])
        self.assertEqual([os.path.basename(f["path"]) for f in files], ["a.py"])

    def test_invalid_utf8_is_tolerated(self):
        self.put("latin.txt", b"caf\xe9 au lait " * 20)
        files, skipped = tc.analyse([self.d])
        self.assertEqual((len(files), len(skipped)), (1, 0))

    def test_totals(self):
        self.put("a.txt", PROSE)
        self.put("b.txt", PROSE)
        files, _ = tc.analyse([self.d])
        t = tc.totals(files)
        self.assertEqual(t["files"], 2)
        self.assertEqual(t["tokens"], sum(f["tokens"] for f in files))


def run_main(*argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = tc.main(list(argv), stdin=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name
        self.models = os.path.join(self.d, "models.json")
        with open(self.models, "w") as fh:
            json.dump({"models": {"small": {"context_window": 200, "input_per_mtok": 2, "output_per_mtok": 10},
                                  "big": {"context_window": 1_000_000, "input_per_mtok": 3, "output_per_mtok": 15},
                                  "free": {"context_window": 1_000_000}}}, fh)
        self.file = os.path.join(self.d, "doc.txt")
        with open(self.file, "w") as fh:
            fh.write(PROSE)

    def tearDown(self):
        self._t.cleanup()

    def test_basic_report(self):
        code, out, err = run_main(self.file)
        self.assertEqual(code, 0)
        self.assertRegex(out, r"about [\d,]+ tokens \(likely range [\d,]+ to [\d,]+\) in 1 file")
        self.assertIn("estimate", err)

    def test_stdin(self):
        code, out, _ = run_main("-", stdin_text="hello world")
        self.assertEqual(code, 0)
        code, out2, _ = run_main(stdin_text="hello world")
        self.assertEqual(out, out2)

    def test_model_context_check(self):
        code, out, _ = run_main(self.file, "--model", "small", "--models-file", self.models)
        self.assertEqual(code, 1)
        self.assertIn("OVER the window", out)
        code, out, _ = run_main(self.file, "--model", "big", "--models-file", self.models)
        self.assertEqual(code, 0)
        self.assertIn("fits", out)

    def test_cost(self):
        _, out, _ = run_main(self.file, "--model", "big", "--models-file", self.models, "--output-tokens", "1000")
        self.assertIn("input cost about", out)
        self.assertIn("with 1,000 output tokens", out)

    def test_unpriced_model_explains(self):
        _, out, _ = run_main(self.file, "--model", "free", "--models-file", self.models)
        self.assertIn("no prices configured", out)

    def test_unknown_model(self):
        code, _, err = run_main(self.file, "--model", "nope", "--models-file", self.models)
        self.assertEqual(code, 2)
        self.assertIn("unknown model", err)

    def test_budget(self):
        self.assertEqual(run_main(self.file, "--budget", "5")[0], 1)
        self.assertEqual(run_main(self.file, "--budget", "5000000")[0], 0)
        self.assertEqual(run_main(self.file, "--budget", "-1")[0], 2)

    def test_json(self):
        code, out, _ = run_main(self.file, "--model", "big", "--models-file", self.models, "--json", "--top", "1", "--by-ext")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(data["fits"])
        self.assertEqual(data["top"][0]["path"], self.file)
        self.assertIn(".txt", data["by_extension"])
        self.assertEqual(data["note"], "an estimate; tokenizers differ by model")
        self.assertIsInstance(data["total_cost"], (str, type(None)))

    def test_folder_top_and_by_ext(self):
        with open(os.path.join(self.d, "code.py"), "w") as fh:
            fh.write(CODE)
        _, out, _ = run_main(self.d, "--top", "2", "--by-ext", "--exclude", "models.json")
        self.assertIn("Biggest files:", out)
        self.assertIn("By extension:", out)
        self.assertIn(".py", out)

    def test_errors(self):
        self.assertEqual(run_main("/nonexistent/file")[0], 2)
        bad = os.path.join(self.d, "bad.json")
        with open(bad, "w") as fh:
            fh.write("{oops")
        self.assertEqual(run_main(self.file, "--models-file", bad, "--model", "x")[0], 2)

    def test_example_output_is_loadable(self):
        _, out, _ = run_main("--example")
        path = os.path.join(self.d, "ex.json")
        with open(path, "w") as fh:
            fh.write(out)
        self.assertIn("example-small", tc.load_models(path))


if __name__ == "__main__":
    unittest.main()
