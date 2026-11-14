import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

import trojansrc as t

RLO = chr(0x202E)
LRO = chr(0x202D)
PDF = chr(0x202C)
RLI = chr(0x2067)
PDI = chr(0x2069)
LRI = chr(0x2066)
ZWSP = chr(0x200B)
ZWJ = chr(0x200D)
BOM = chr(0xFEFF)
CYR_A = chr(0x0430)
CYR_O = chr(0x043E)
CYR_E = chr(0x0435)
GRK_O = chr(0x03BF)


def run(argv, stdin_bytes=None):
    out, err = io.StringIO(), io.StringIO()
    old = t.sys.stdin
    if stdin_bytes is not None:
        t.sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes))
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = t.main(argv)
            except SystemExit as e:
                code = e.code
    finally:
        t.sys.stdin = old
    return code, out.getvalue(), err.getvalue()


def codes(text):
    return [f["code"] for f in t.scan_text(text)]


def write(d, name, data):
    p = os.path.join(d, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    kw = {} if isinstance(data, bytes) else {"encoding": "utf-8"}
    with open(p, mode, **kw) as fh:
        fh.write(data)
    return p


class BidiTests(unittest.TestCase):
    def test_classic_comment_attack(self):
        src = "if access_level != 'user':  // " + RLO + " " + LRI + "Check if admin" + PDI + " " + LRI + "\n"
        c = codes(src)
        self.assertIn("bidi-control", c)
        self.assertIn("visual-order", c)

    def test_each_bidi_char_detected(self):
        for cp in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)):
            self.assertIn("bidi-control", codes("x = 1 # " + chr(cp) + "\n"), hex(cp))

    def test_position_reported_one_based(self):
        f = [x for x in t.scan_text("ab\n  c" + RLO + "d\n") if x["code"] == "bidi-control"][0]
        self.assertEqual((f["line"], f["col"]), (2, 4))
        self.assertEqual(f["codepoint"], "U+202E")
        self.assertIn("RIGHT-TO-LEFT OVERRIDE", f["name"])

    def test_unterminated_bidi(self):
        self.assertIn("bidi-unterminated", codes("s = '" + RLO + "abc'\n"))

    def test_balanced_bidi_not_unterminated(self):
        self.assertNotIn("bidi-unterminated", codes("s = '" + RLO + "abc" + PDF + "'\n"))

    def test_isolates_balanced(self):
        self.assertNotIn("bidi-unterminated", codes("s = '" + RLI + "abc" + PDI + "'\n"))

    def test_bidi_in_string_context(self):
        f = [x for x in t.scan_text('x = "a' + RLO + 'b"\n') if x["code"] == "bidi-control"][0]
        self.assertEqual(f["context"], "string")

    def test_bidi_in_comment_context(self):
        f = [x for x in t.scan_text('x = 1  # a' + RLO + 'b\n') if x["code"] == "bidi-control"][0]
        self.assertEqual(f["context"], "comment")

    def test_block_comment_tracked_across_lines(self):
        src = "/* start\n middle " + RLO + " end */\ncode()\n"
        f = [x for x in t.scan_text(src) if x["code"] == "bidi-control"][0]
        self.assertEqual(f["context"], "comment")

    def test_bidi_mark_medium(self):
        f = [x for x in t.scan_text("x = 1  # a" + chr(0x200F) + "\n") if x["code"] == "bidi-mark"]
        self.assertEqual(f[0]["severity"], "medium")


class InvisibleTests(unittest.TestCase):
    def test_zero_width_in_identifier(self):
        f = [x for x in t.scan_text("is" + ZWSP + "admin = False\n") if x["code"] == "invisible-char"][0]
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["col"], 3)
        self.assertEqual(f["codepoint"], "U+200B")

    def test_zero_width_in_string(self):
        f = [x for x in t.scan_text('x = "pass' + ZWSP + 'word"\n') if x["code"] == "invisible-char"][0]
        self.assertEqual(f["context"], "string")
        self.assertEqual(f["severity"], "high")

    def test_zwj_between_non_ascii_in_comment_low(self):
        src = "# " + chr(0x0915) + ZWJ + chr(0x0937) + "\n"
        f = [x for x in t.scan_text(src) if x["code"] == "invisible-char"][0]
        self.assertEqual(f["severity"], "low")

    def test_word_joiner_and_soft_hyphen(self):
        self.assertIn("invisible-char", codes("a" + chr(0x2060) + "b = 1\n"))
        self.assertIn("invisible-char", codes("a" + chr(0x00AD) + "b = 1\n"))

    def test_tag_characters(self):
        f = [x for x in t.scan_text("x = 1 # " + chr(0xE0041) + "\n") if x["code"] == "invisible-char"]
        self.assertEqual(f[0]["severity"], "high")

    def test_bom_at_start_allowed(self):
        self.assertEqual(codes(BOM + "x = 1\n"), [])

    def test_bom_midfile(self):
        f = [x for x in t.scan_text("x = 1\ny = " + BOM + "2\n") if x["code"] == "bom-midfile"][0]
        self.assertEqual((f["line"], f["col"]), (2, 5))

    def test_bom_line1_not_col1(self):
        self.assertIn("bom-midfile", codes("x" + BOM + "\n"))

    def test_nul_byte(self):
        f = [x for x in t.scan_text("ab\x00cd\n") if x["code"] == "nul-byte"][0]
        self.assertEqual((f["line"], f["col"]), (1, 3))

    def test_control_char_escape(self):
        self.assertIn("control-char", codes("echo \x1b[2J\n"))

    def test_unicode_line_separator(self):
        self.assertIn("unicode-linebreak", codes("x = 1" + chr(0x2028) + "y = 2\n"))

    def test_tab_and_crlf_not_flagged(self):
        self.assertEqual(codes("a\tb\r\nc\r\n"), [])


class HomoglyphTests(unittest.TestCase):
    def test_cyrillic_in_latin_identifier(self):
        src = "p" + CYR_A + "ssword = 1\n"
        f = [x for x in t.scan_text(src) if x["code"] == "homoglyph"][0]
        self.assertEqual(f["col"], 2)
        self.assertEqual(f["severity"], "high")
        self.assertIn("looks like 'a'", f["message"])
        self.assertEqual(f["name"], "CYRILLIC SMALL LETTER A")

    def test_greek_omicron_in_identifier(self):
        self.assertIn("homoglyph", codes("f" + GRK_O + GRK_O + " = 1\n"))

    def test_mixed_script_without_lookalike(self):
        src = "name_" + chr(0x0434) + " = 1\n"  # Cyrillic de does not look Latin
        self.assertIn("mixed-script", codes(src))

    def test_plain_russian_comment_not_flagged(self):
        self.assertEqual(codes("# " + chr(0x043F) + chr(0x0440) + chr(0x0438) + chr(0x0432) + chr(0x0435) + chr(0x0442) + "\n"), [])

    def test_plain_japanese_not_mixed(self):
        src = "# " + chr(0x65E5) + chr(0x672C) + chr(0x3053) + chr(0x3093) + "\n"
        self.assertEqual(codes(src), [])

    def test_accented_latin_ok(self):
        self.assertEqual(codes("caf" + chr(0xE9) + " = 1\n"), [])

    def test_combining_mark_ok(self):
        self.assertEqual(codes("cafe" + chr(0x0301) + " = 1\n"), [])

    def test_lookalike_only_identifier_in_code(self):
        src = CYR_A + CYR_E + CYR_O + " = 1\n"
        self.assertIn("lookalike-identifier", codes(src))

    def test_lookalike_only_in_comment_not_flagged(self):
        self.assertEqual(codes("# " + CYR_A + CYR_E + CYR_O + "\n"), [])

    def test_homoglyph_in_string_medium(self):
        src = 'url = "p' + CYR_A + 'ypal.com"\n'
        f = [x for x in t.scan_text(src) if x["code"] == "homoglyph"][0]
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["context"], "string")

    def test_digit_and_underscore_ignored_for_script(self):
        self.assertEqual(codes("x_1 = 2\n"), [])


class PreviewTests(unittest.TestCase):
    def test_preview_escapes(self):
        p = t.preview_line(["a" + RLO + "b" + CYR_A + "\\"], 1)
        self.assertEqual(p, "a\\u202eb\\u0430\\\\")

    def test_preview_is_ascii(self):
        p = t.preview_line([chr(0x1F600) + ZWSP + "x\x1b"], 1)
        self.assertTrue(p.isascii())
        self.assertIn("\\U0001f600", p)

    def test_preview_in_cli(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "x = 1  # a" + RLO + "b\n")
            code, out, _ = run([d, "--fix-preview"])
        self.assertEqual(code, 1)
        self.assertIn("\\u202e", out)
        self.assertNotIn(RLO, out)

    def test_preview_in_json(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "x = 1  # a" + RLO + "b\n")
            code, out, _ = run([d, "--fix-preview", "--json"])
        data = json.loads(out)
        self.assertIn("preview", data["findings"][0])
        self.assertNotIn("_cols", data["findings"][0])

    def test_preview_does_not_modify_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "a.py", "x = 1  # a" + RLO + "b\n")
            with open(p, "rb") as fh:
                before = fh.read()
            run([d, "--fix-preview"])
            with open(p, "rb") as fh:
                self.assertEqual(fh.read(), before)


class CliTests(unittest.TestCase):
    def test_clean_exit_0(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "print('hello')\n")
            code, out, _ = run([d])
        self.assertEqual(code, 0)
        self.assertIn("0 finding", out)

    def test_findings_exit_1(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "x = '" + RLO + "'\n")
            code, out, _ = run([d])
        self.assertEqual(code, 1)
        self.assertIn("a.py:1:6:", out)
        self.assertIn("U+202E", out)

    def test_output_never_contains_raw_bidi(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "x = '" + RLO + ZWSP + CYR_A + "'\n")
            _, out, _ = run([d, "--fix-preview"])
        for ch in (RLO, ZWSP, CYR_A):
            self.assertNotIn(ch, out)

    def test_missing_path_exit_2(self):
        code, _, err = run(["/nonexistent/dir/zzz"])
        self.assertEqual(code, 2)

    def test_no_args_exit_2(self):
        code, _, _ = run([])
        self.assertEqual(code, 2)

    def test_bad_max_bytes_exit_2(self):
        code, _, _ = run(["--max-bytes", "0", "."])
        self.assertEqual(code, 2)

    def test_ignore_ext(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.md", "x" + RLO + "\n")
            write(d, "b.py", "ok = 1\n")
            code, _, _ = run([d, "--ignore-ext", "md"])
            self.assertEqual(code, 0)
            code, _, _ = run([d, "--ignore-ext", ".MD,txt"])
            self.assertEqual(code, 0)
            code, _, _ = run([d])
            self.assertEqual(code, 1)

    def test_ignore_ext_on_explicit_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "a.md", "x" + RLO + "\n")
            code, _, _ = run([p, "--ignore-ext", "md"])
        self.assertEqual(code, 0)

    def test_skips_git_dir(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, ".git/hooks/x", "x" + RLO + "\n")
            write(d, "ok.py", "x = 1\n")
            code, out, _ = run([d])
        self.assertEqual(code, 0)

    def test_recurses_subdirs(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a/b/c.py", "x" + RLO + "\n")
            code, out, _ = run([d])
        self.assertEqual(code, 1)

    def test_binary_file_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "img.bin", bytes(range(256)) * 20)
            code, out, _ = run([d])
        self.assertEqual(code, 0)
        self.assertIn("skipped", out)

    def test_mostly_nul_binary_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "z.bin", b"\x00" * 500 + b"abc")
            code, out, _ = run([d])
        self.assertEqual(code, 0)

    def test_stray_nul_in_text_is_finding(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.c", b"int main() {" + b"\x00" + b"return 0; }\n" + b"x" * 2000)
            code, out, _ = run([d])
        self.assertEqual(code, 1)
        self.assertIn("nul-byte", out)

    def test_invalid_utf8_skipped_no_crash(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "l.c", b"/* caf\xe9 */\n")
            code, out, _ = run([d])
        self.assertEqual(code, 0)
        self.assertIn("not valid UTF-8", out)

    def test_large_file_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "big.py", "x = 1\n" * 1000)
            code, out, _ = run([d, "--max-bytes", "100"])
        self.assertEqual(code, 0)
        self.assertIn("larger than 100", out)

    def test_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            with tempfile.TemporaryDirectory() as other:
                write(other, "evil.py", "x" + RLO + "\n")
                try:
                    os.symlink(os.path.join(other, "evil.py"), os.path.join(d, "link.py"))
                    os.symlink(other, os.path.join(d, "linkdir"))
                except (OSError, NotImplementedError):
                    self.skipTest("symlinks unavailable")
                code, out, _ = run([d])
        self.assertEqual(code, 0)
        self.assertIn("symlink", out)

    def test_hostile_filename_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            name = "a" + chr(0x1B) + "b" + chr(0x202E) + ".py"
            try:
                write(d, name, "x" + RLO + "\n")
            except (OSError, UnicodeError):
                self.skipTest("filesystem rejects name")
            code, out, _ = run([d])
        self.assertEqual(code, 1)
        self.assertNotIn(chr(0x1B), out)
        self.assertNotIn(RLO, out)
        self.assertIn("\\x1b", out)

    def test_stdin(self):
        code, out, _ = run(["-"], stdin_bytes=("x = '" + RLO + "'\n").encode("utf-8"))
        self.assertEqual(code, 1)
        self.assertIn("<stdin>:1:6", out)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "p" + CYR_A + "ss = 1\n")
            code, out, _ = run([d, "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["findings"][0]["code"], "homoglyph")
        self.assertEqual(data["summary"]["files_scanned"], 1)
        self.assertEqual(data["findings"][0]["line"], 1)

    def test_min_severity_filters(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "# a" + chr(0x200F) + "\n")
            code, _, _ = run([d, "--min-severity", "high"])
            self.assertEqual(code, 0)
            code, _, _ = run([d, "--min-severity", "medium"])
            self.assertEqual(code, 1)

    def test_empty_file_ok(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "e.py", "")
            code, _, _ = run([d])
        self.assertEqual(code, 0)

    def test_very_long_line_no_crash(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "l.py", "x = '" + ("a" * 200000) + RLO + "'\n")
            code, _, _ = run([d])
        self.assertEqual(code, 1)

    def test_many_findings_one_file(self):
        self.assertEqual(len([c for c in codes((RLO + "\n") * 500) if c == "bidi-control"]), 500)

    def test_file_with_bom_utf8_ok(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "b.py", b"\xef\xbb\xbfx = 1\n")
            code, _, _ = run([d])
        self.assertEqual(code, 0)

    def test_directory_file_order_stable(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "b.py", "x" + RLO + "\n")
            write(d, "a.py", "x" + RLO + "\n")
            _, out, _ = run([d])
        self.assertLess(out.index("a.py"), out.index("b.py"))


if __name__ == "__main__":
    unittest.main()
