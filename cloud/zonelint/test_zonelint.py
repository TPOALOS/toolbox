import contextlib
import io
import json
import os
import tempfile
import unittest

import zonelint as zl

HEAD = """$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 900 1209600 300
@ IN NS ns1.example.com.
@ IN NS ns2.example.com.
ns1 IN A 192.0.2.1
ns2 IN A 192.0.2.2
@ IN TXT "v=spf1 -all"
_dmarc IN TXT "v=DMARC1; p=reject"
@ IN CAA 0 issue "letsencrypt.org"
"""


def lint(text, **kw):
    return zl.lint_text(text, **kw)[2]


def rules(text, **kw):
    return [f["rule"] for f in lint(text, **kw)]


def run_main(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = zl.main(args)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TmpMixin(object):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, content, mode="w"):
        p = os.path.join(self.dir, name)
        with open(p, mode) as fh:
            fh.write(content)
        return p


class BaselineTests(unittest.TestCase):
    def test_clean_zone_has_no_findings(self):
        self.assertEqual(lint(HEAD), [])

    def test_counts_records(self):
        n, apex, _ = zl.lint_text(HEAD)
        self.assertEqual(n, 8)
        self.assertEqual(apex, "example.com.")


class ParserTests(unittest.TestCase):
    def test_parentheses_continuation_and_comments(self):
        text = "$ORIGIN example.com.\n@ IN SOA ns1 host ( 1 ; serial\n 2 3 ; x\n 4 5 )\n"
        recs, problems, _ = zl.parse_zone(text)
        self.assertEqual(problems, [])
        self.assertEqual(recs[0].rdata, ["ns1", "host", "1", "2", "3", "4", "5"])

    def test_unbalanced_open_paren(self):
        _, problems, _ = zl.parse_zone("$ORIGIN a.example.\n@ IN SOA ( a b\n")
        self.assertTrue(any("unbalanced" in m for _, m in problems))

    def test_unbalanced_close_paren(self):
        _, problems, _ = zl.parse_zone("$ORIGIN a.example.\n@ IN A 192.0.2.1 )\n")
        self.assertTrue(problems)

    def test_txt_with_quotes_semicolon_and_spaces(self):
        recs, problems, _ = zl.parse_zone('$ORIGIN a.example.\n@ IN TXT "v=spf1 ; not a comment" "second"\n')
        self.assertEqual(recs[0].rdata, ["v=spf1 ; not a comment", "second"])
        self.assertEqual(problems, [])

    def test_escaped_quote_in_txt(self):
        recs, _, _ = zl.parse_zone('$ORIGIN a.example.\n@ IN TXT "a \\" b"\n')
        self.assertEqual(len(recs[0].rdata), 1)

    def test_unterminated_quote(self):
        _, problems, _ = zl.parse_zone('$ORIGIN a.example.\n@ IN TXT "oops\n')
        self.assertTrue(any("unterminated" in m for _, m in problems))

    def test_relative_and_absolute_names(self):
        recs, _, _ = zl.parse_zone("$ORIGIN example.com.\nwww IN A 192.0.2.1\nabs.other.test. IN A 192.0.2.2\n@ IN A 192.0.2.3\n")
        self.assertEqual([r.owner for r in recs], ["www.example.com.", "abs.other.test.", "example.com."])

    def test_owner_inheritance(self):
        recs, _, _ = zl.parse_zone("$ORIGIN example.com.\nhost IN A 192.0.2.1\n    IN AAAA 2001:db8::1\n")
        self.assertEqual(recs[1].owner, "host.example.com.")

    def test_first_record_without_owner(self):
        recs, problems, _ = zl.parse_zone("  IN A 192.0.2.1\n")
        self.assertEqual(recs, [])
        self.assertTrue(problems)

    def test_ttl_units_and_class_order(self):
        recs, _, _ = zl.parse_zone("$ORIGIN e.test.\na 1h30m IN A 192.0.2.1\nb IN 2d A 192.0.2.1\n")
        self.assertEqual(recs[0].ttl, 5400)
        self.assertEqual(recs[1].ttl, 172800)

    def test_ttl_directive_and_default(self):
        recs, _, _ = zl.parse_zone("$ORIGIN e.test.\n$TTL 1d\na IN A 192.0.2.1\n")
        self.assertEqual(recs[0].ttl, 86400)

    def test_origin_changes_midfile(self):
        recs, _, _ = zl.parse_zone("$ORIGIN a.test.\nx IN A 192.0.2.1\n$ORIGIN b.test.\nx IN A 192.0.2.2\n")
        self.assertEqual([r.owner for r in recs], ["x.a.test.", "x.b.test."])

    def test_relative_origin_directive(self):
        recs, _, _ = zl.parse_zone("$ORIGIN test.\n$ORIGIN sub\nx IN A 192.0.2.1\n")
        self.assertEqual(recs[0].owner, "x.sub.test.")

    def test_owner_is_case_insensitive(self):
        recs, _, _ = zl.parse_zone("$ORIGIN Example.COM.\nWWW IN A 192.0.2.1\n")
        self.assertEqual(recs[0].owner, "www.example.com.")

    def test_bad_ttl_directive(self):
        _, problems, _ = zl.parse_zone("$TTL abc\n")
        self.assertTrue(problems)

    def test_include_is_noted_not_followed(self):
        _, _, notes = zl.parse_zone("$INCLUDE /etc/passwd\n")
        self.assertEqual(len(notes), 1)

    def test_comment_only_and_blank_lines(self):
        recs, problems, _ = zl.parse_zone("; hi\n\n   ; x\n")
        self.assertEqual((recs, problems), ([], []))

    def test_missing_type(self):
        _, problems, _ = zl.parse_zone("$ORIGIN a.test.\nhost IN\n")
        self.assertTrue(problems)


class SoaNsTests(unittest.TestCase):
    def test_missing_soa(self):
        self.assertIn("ZL100", rules("$ORIGIN example.com.\n@ IN NS ns1.example.com.\n@ IN NS ns2.example.com.\n"))

    def test_multiple_soa(self):
        self.assertIn("ZL101", rules(HEAD + "@ IN SOA ns1.example.com. h.example.com. 1 2 3 4 5\n"))

    def test_single_ns(self):
        text = HEAD.replace("@ IN NS ns2.example.com.\n", "")
        self.assertIn("ZL111", rules(text))

    def test_no_ns(self):
        text = HEAD.replace("@ IN NS ns1.example.com.\n", "").replace("@ IN NS ns2.example.com.\n", "")
        self.assertIn("ZL110", rules(text))

    def test_soa_wrong_field_count(self):
        text = HEAD.replace("2024010101 7200 900 1209600 300", "2024010101 7200")
        self.assertIn("ZL102", rules(text))

    def test_soa_rname_at_sign(self):
        self.assertIn("ZL103", rules(HEAD.replace("hostmaster.example.com.", "root@localhost.")))

    def test_serial_not_dated_info(self):
        f = [x for x in lint(HEAD.replace("2024010101", "12345")) if x["rule"] == "ZL105"]
        self.assertEqual(f[0]["severity"], "info")

    def test_serial_too_big(self):
        self.assertIn("ZL104", rules(HEAD.replace("2024010101", "99999999999")))

    def test_serial_zero(self):
        self.assertIn("ZL104", rules(HEAD.replace("2024010101", "0")))

    def test_serial_dated_ok(self):
        self.assertNotIn("ZL105", rules(HEAD))

    def test_soa_expire_short(self):
        self.assertIn("ZL106", rules(HEAD.replace("1209600", "100")))

    def test_out_of_zone_record(self):
        self.assertIn("ZL240", rules(HEAD + "other.test. IN A 192.0.2.9\n"))


class CnameTests(unittest.TestCase):
    def test_cname_at_apex(self):
        self.assertIn("ZL120", rules(HEAD + "@ IN CNAME other.example.net.\n"))

    def test_cname_coexists(self):
        r = rules(HEAD + "www IN CNAME a.example.net.\nwww IN A 192.0.2.5\n")
        self.assertIn("ZL121", r)

    def test_cname_with_txt_coexists(self):
        self.assertIn("ZL121", rules(HEAD + 'www IN CNAME a.example.net.\nwww IN TXT "x"\n'))

    def test_cname_with_dnssec_ok(self):
        self.assertNotIn("ZL121", rules(HEAD + "www IN CNAME a.example.net.\nwww IN NSEC z.example.com. A\n"))

    def test_multiple_cname(self):
        self.assertIn("ZL122", rules(HEAD + "w IN CNAME a.example.net.\nw IN CNAME b.example.net.\n"))

    def test_lone_cname_ok(self):
        r = rules(HEAD + "www IN CNAME a.example.net.\n")
        self.assertNotIn("ZL121", r)
        self.assertNotIn("ZL120", r)

    def test_mx_to_cname(self):
        self.assertIn("ZL130", rules(HEAD + "m IN CNAME a.example.net.\n@ IN MX 10 m\n"))

    def test_mx_to_ip(self):
        f = [x for x in lint(HEAD + "@ IN MX 10 192.0.2.7\n") if x["rule"] == "ZL130"]
        self.assertEqual(f[0]["severity"], "high")

    def test_ns_to_cname(self):
        self.assertIn("ZL140", rules(HEAD + "n IN CNAME a.example.net.\n@ IN NS n\n"))

    def test_ns_to_ip(self):
        self.assertIn("ZL140", rules(HEAD + "@ IN NS 192.0.2.8\n"))

    def test_null_mx_ok(self):
        r = rules(HEAD + "@ IN MX 0 .\n")
        self.assertNotIn("ZL130", r)

    def test_takeover_prone_suffixes(self):
        for tgt in ("x.herokuapp.com.", "u.github.io.", "a.azurewebsites.net.",
                    "b.s3-website-us-east-1.amazonaws.com.", "c.cloudfront.net."):
            f = [x for x in lint(HEAD + "t IN CNAME %s\n" % tgt) if x["rule"] == "ZL180"]
            self.assertEqual(len(f), 1, tgt)
            self.assertEqual(f[0]["severity"], "info")
            self.assertIn("verify the target still exists", f[0]["message"])

    def test_normal_cname_not_takeover(self):
        self.assertNotIn("ZL180", rules(HEAD + "t IN CNAME lb.example.net.\n"))

    def test_lookalike_suffix_not_matched(self):
        self.assertNotIn("ZL180", rules(HEAD + "t IN CNAME notgithub.io.example.org.\n"))


class RecordRuleTests(unittest.TestCase):
    def test_wildcard_info(self):
        f = [x for x in lint(HEAD + "*.x IN A 192.0.2.5\n") if x["rule"] == "ZL150"]
        self.assertEqual(f[0]["severity"], "info")

    def test_low_ttl(self):
        self.assertIn("ZL160", rules(HEAD + "a 5 IN A 192.0.2.5\n"))

    def test_high_ttl(self):
        self.assertIn("ZL161", rules(HEAD + "a 99999999 IN A 192.0.2.5\n"))

    def test_ttl_thresholds_configurable(self):
        self.assertNotIn("ZL160", rules(HEAD + "a 5 IN A 192.0.2.5\n", min_ttl=1))

    def test_normal_ttl_ok(self):
        r = rules(HEAD + "a 300 IN A 192.0.2.5\n")
        self.assertNotIn("ZL160", r)
        self.assertNotIn("ZL161", r)

    def test_any_type(self):
        self.assertIn("ZL190", rules(HEAD + "a IN ANY 192.0.2.5\n"))

    def test_unknown_type_low(self):
        self.assertIn("ZL191", rules(HEAD + "a IN BOGUS x\n"))

    def test_rfc3597_type_ok(self):
        self.assertNotIn("ZL191", rules(HEAD + "a IN TYPE65280 \\# 1 00\n"))

    def test_private_a(self):
        for ip in ("10.1.2.3", "172.16.0.9", "192.168.5.5", "127.0.0.1", "169.254.1.1", "100.64.0.1"):
            self.assertIn("ZL210", rules(HEAD + "p IN A %s\n" % ip), ip)

    def test_private_aaaa(self):
        self.assertIn("ZL210", rules(HEAD + "p IN AAAA fd00::1\n"))
        self.assertIn("ZL210", rules(HEAD + "p IN AAAA ::1\n"))

    def test_public_and_doc_addresses_ok(self):
        r = rules(HEAD + "p IN A 8.8.8.8\nq IN A 198.51.100.4\nr IN AAAA 2001:db8::5\n")
        self.assertNotIn("ZL210", r)

    def test_allow_private_option(self):
        self.assertNotIn("ZL210", rules(HEAD + "p IN A 10.0.0.1\n", allow_private=True))

    def test_invalid_address(self):
        self.assertIn("ZL211", rules(HEAD + "p IN A 999.1.1.1\n"))

    def test_a_with_ipv6(self):
        self.assertIn("ZL211", rules(HEAD + "p IN A 2001:db8::1\n"))

    def test_txt_string_over_255(self):
        self.assertIn("ZL250", rules(HEAD + 'long IN TXT "%s"\n' % ("a" * 300)))

    def test_trailing_dot_mistake_target(self):
        f = [x for x in lint(HEAD + "t IN CNAME host.example.com\n") if x["rule"] == "ZL200"]
        self.assertEqual(len(f), 1)
        self.assertIn("host.example.com.example.com.", f[0]["message"])

    def test_trailing_dot_mistake_mx(self):
        self.assertIn("ZL200", rules(HEAD + "@ IN MX 10 mail.example.org\n"))

    def test_trailing_dot_mistake_owner(self):
        self.assertIn("ZL200", rules(HEAD + "www.example.com IN A 192.0.2.5\n"))

    def test_short_relative_names_ok(self):
        self.assertNotIn("ZL200", rules(HEAD + "t IN CNAME host\nu IN CNAME a.b\n"))

    def test_no_ttl_info(self):
        text = "$ORIGIN example.com.\n@ IN SOA a. b. 2024010101 1 1 100 1\nx IN A 192.0.2.1\n"
        self.assertIn("ZL162", rules(text))


class MailPolicyTests(unittest.TestCase):
    def test_missing_spf(self):
        self.assertIn("ZL170", rules(HEAD.replace('@ IN TXT "v=spf1 -all"\n', "")))

    def test_multiple_spf(self):
        self.assertIn("ZL171", rules(HEAD + '@ IN TXT "v=spf1 mx -all"\n'))

    def test_spf_plus_all(self):
        self.assertIn("ZL172", rules(HEAD.replace("-all", "+all")))

    def test_spf_split_strings(self):
        text = HEAD.replace('"v=spf1 -all"', '"v=spf1 " "-all"')
        self.assertNotIn("ZL170", rules(text))

    def test_missing_dmarc(self):
        self.assertIn("ZL173", rules(HEAD.replace('_dmarc IN TXT "v=DMARC1; p=reject"\n', "")))

    def test_multiple_dmarc(self):
        self.assertIn("ZL174", rules(HEAD + '_dmarc IN TXT "v=DMARC1; p=none"\n'))

    def test_missing_caa_info(self):
        f = [x for x in lint(HEAD.replace('@ IN CAA 0 issue "letsencrypt.org"\n', "")) if x["rule"] == "ZL220"]
        self.assertEqual(f[0]["severity"], "info")

    def test_spf_severity_depends_on_mx(self):
        text = HEAD.replace('@ IN TXT "v=spf1 -all"\n', "")
        self.assertEqual([x for x in lint(text) if x["rule"] == "ZL170"][0]["severity"], "info")
        text += "@ IN MX 10 mail.example.com.\nmail IN A 192.0.2.3\n"
        self.assertEqual([x for x in lint(text) if x["rule"] == "ZL170"][0]["severity"], "low")


class OriginTests(unittest.TestCase):
    def test_origin_option_used(self):
        text = "@ IN SOA ns1 host 2024010101 1 1 100 1\n@ IN NS ns1\n@ IN NS ns2\n"
        n, apex, _ = zl.lint_text(text, origin="example.org")
        self.assertEqual(apex, "example.org.")

    def test_unknown_origin_reported(self):
        self.assertIn("ZL001", rules("www IN A 192.0.2.1\n"))


class HostileInputTests(TmpMixin, unittest.TestCase):
    def test_binary_refused(self):
        p = self.write("z", b"\x00\x01\x02", mode="wb")
        self.assertEqual(run_main([p])[0], 2)

    def test_bad_utf8_refused(self):
        p = self.write("z", b"$ORIGIN a.test.\n\xff\xfe\n", mode="wb")
        self.assertEqual(run_main([p])[0], 2)

    def test_size_cap(self):
        p = self.write("z", HEAD)
        self.assertEqual(run_main([p, "--max-bytes", "20"])[0], 2)

    def test_symlink_refused(self):
        p = self.write("real", HEAD)
        link = os.path.join(self.dir, "link")
        os.symlink(p, link)
        rc, out, err = run_main([link])
        self.assertEqual(rc, 2)
        self.assertIn("symlink", err)

    def test_directory_refused(self):
        self.assertEqual(run_main([self.dir])[0], 2)

    def test_missing_file(self):
        self.assertEqual(run_main([os.path.join(self.dir, "none")])[0], 2)

    def test_control_chars_in_names_sanitized(self):
        text = HEAD + "ev\x1b[31mil IN A 192.0.2.1\nbad IN BOG\x07US x\n"
        p = self.write("z", text)
        rc, out, err = run_main([p])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)

    def test_include_never_read(self):
        secret = self.write("secret.txt", "TOPSECRET\n")
        p = self.write("z", HEAD + "$INCLUDE %s\n" % secret)
        rc, out, err = run_main([p])
        self.assertNotIn("TOPSECRET", out)
        self.assertIn("not processed", out)

    def test_huge_single_line(self):
        text = HEAD + "x IN TXT " + "\"a\" " * 100000 + "\n"
        zl.lint_text(text)

    def test_many_unclosed_parens_no_crash(self):
        zl.lint_text("$ORIGIN a.test.\n" + "( " * 5000 + "\n")

    def test_garbage_lines(self):
        zl.lint_text("\t\t)))((( \"\"\" ; \n$$$$\n@@@ IN\n $TTL\n$ORIGIN\n")

    def test_record_limit(self):
        old = zl.MAX_RECORDS
        zl.MAX_RECORDS = 5
        try:
            recs, problems, _ = zl.parse_zone("$ORIGIN a.test.\n" + "x IN A 192.0.2.1\n" * 20)
        finally:
            zl.MAX_RECORDS = old
        self.assertEqual(len(recs), 5)
        self.assertTrue(any("limit" in m for _, m in problems))


class CliTests(TmpMixin, unittest.TestCase):
    def test_clean_exit_0(self):
        rc, out, err = run_main([self.write("a.zone", HEAD)])
        self.assertEqual(rc, 0, out)
        self.assertIn("no findings", out)

    def test_findings_exit_1(self):
        self.assertEqual(run_main([self.write("a.zone", HEAD + "@ IN CNAME x.example.net.\n")])[0], 1)

    def test_info_only_clean_by_default(self):
        text = HEAD.replace('@ IN CAA 0 issue "letsencrypt.org"\n', "")
        p = self.write("a.zone", text)
        self.assertEqual(run_main([p])[0], 0)
        self.assertEqual(run_main([p, "--fail-on", "info"])[0], 1)

    def test_json_shape(self):
        p = self.write("a.zone", HEAD + "@ IN CNAME x.example.net.\n")
        rc, out, err = run_main([p, "--json"])
        data = json.loads(out)
        r = data["results"][0]
        self.assertEqual(data["tool"], "zonelint")
        self.assertEqual(r["zone"], "example.com.")
        self.assertEqual(r["findings"][0]["severity"], "high")

    def test_min_severity(self):
        p = self.write("a.zone", HEAD + "*.w IN A 192.0.2.5\n")
        rc, out, err = run_main([p, "--min-severity", "medium", "--json"])
        self.assertEqual(json.loads(out)["results"][0]["findings"], [])

    def test_usage_error(self):
        self.assertEqual(run_main([])[0], 2)

    def test_bad_option_values(self):
        p = self.write("a.zone", HEAD)
        self.assertEqual(run_main([p, "--max-bytes", "0"])[0], 2)
        self.assertEqual(run_main([p, "--min-ttl", "-1"])[0], 2)
        self.assertEqual(run_main([p, "--origin", "bad\x1borigin"])[0], 2)

    def test_origin_option_cli(self):
        text = "@ IN SOA ns1 host 2024010101 7200 900 1209600 300\n@ IN NS ns1\n@ IN NS ns2\n"
        rc, out, err = run_main([self.write("a.zone", text), "--origin", "example.org.", "--json"])
        self.assertEqual(json.loads(out)["results"][0]["zone"], "example.org.")

    def test_error_dominates(self):
        rc, out, err = run_main([self.write("a.zone", HEAD), os.path.join(self.dir, "missing")])
        self.assertEqual(rc, 2)

    def test_read_only(self):
        p = self.write("a.zone", HEAD)
        before = os.stat(p).st_mtime_ns
        run_main([p])
        self.assertEqual(os.stat(p).st_mtime_ns, before)
        self.assertEqual(os.listdir(self.dir), ["a.zone"])

    def test_no_network_imports(self):
        with open(zl.__file__) as fh:
            src = fh.read()
        self.assertNotIn("import socket", src)
        self.assertNotIn("urllib", src)

    def test_sorted_high_first(self):
        f = lint(HEAD + "@ IN CNAME x.example.net.\n*.w IN A 192.0.2.5\n")
        self.assertEqual(f[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
