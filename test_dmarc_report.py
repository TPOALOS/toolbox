import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
import zipfile

import dmarc_report as dr


def rec(ip, count, disp="none", dkim="pass", spf="pass", hf="example.com",
        dkim_auth="pass", spf_auth="pass"):
    return """<record><row><source_ip>%s</source_ip><count>%s</count><policy_evaluated>
<disposition>%s</disposition><dkim>%s</dkim><spf>%s</spf></policy_evaluated></row>
<identifiers><header_from>%s</header_from><envelope_from>%s</envelope_from></identifiers>
<auth_results><dkim><domain>%s</domain><result>%s</result><selector>s1</selector></dkim>
<spf><domain>%s</domain><result>%s</result></spf></auth_results></record>""" % (
        ip, count, disp, dkim, spf, hf, hf, hf, dkim_auth, hf, spf_auth)


def report(records=None, org="Reporter Example", begin=1767225600, end=1767311999, domain="example.com", extra=""):
    if records is None:
        records = [rec("192.0.2.10", 100), rec("198.51.100.7", 5, "reject", "fail", "fail", dkim_auth="fail", spf_auth="fail")]
    return """<?xml version="1.0" encoding="UTF-8"?>
<feedback>%s<report_metadata><org_name>%s</org_name><email>reports.example.test</email>
<report_id>r-1</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>
<policy_published><domain>%s</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><pct>100</pct></policy_published>
%s</feedback>""" % (extra, org, begin, end, domain, "".join(records))


def summ(xml):
    return dr.summarise([dr.parse_report(dr.parse_xml(xml.encode()))])


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = dr.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def write(self, name, data):
        p = os.path.join(self.d.name, name)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return p


class ParseTests(unittest.TestCase):
    def test_metadata(self):
        r = dr.parse_report(dr.parse_xml(report().encode()))
        self.assertEqual(r["org"], "Reporter Example")
        self.assertEqual(r["policy"]["domain"], "example.com")
        self.assertEqual(r["policy"]["p"], "reject")
        self.assertEqual(r["begin"], 1767225600)

    def test_records(self):
        r = dr.parse_report(dr.parse_xml(report().encode()))
        self.assertEqual(len(r["records"]), 2)
        self.assertEqual(r["records"][1]["disposition"], "reject")
        self.assertEqual(r["records"][0]["dkim_auth"][0]["selector"], "s1")

    def test_namespace_tolerated(self):
        x = report().replace("<feedback>", '<feedback xmlns="urn:example:dmarc">')
        self.assertEqual(summ(x)["total_messages"], 105)

    def test_wrong_root(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_report(dr.parse_xml(b"<html/>"))

    def test_malformed_xml(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b"<feedback><record>")

    def test_negative_count_skipped(self):
        s = summ(report([rec("192.0.2.1", -5), rec("192.0.2.2", 3)]))
        self.assertEqual(s["total_messages"], 3)
        self.assertEqual(s["skipped_records"], 1)

    def test_nonnumeric_count_skipped(self):
        s = summ(report([rec("192.0.2.1", "lots")]))
        self.assertEqual(s["skipped_records"], 1)

    def test_huge_count_skipped(self):
        s = summ(report([rec("192.0.2.1", 10 ** 15)]))
        self.assertEqual(s["skipped_records"], 1)

    def test_missing_ip_skipped(self):
        s = summ(report([rec("", 3)]))
        self.assertEqual(s["skipped_records"], 1)

    def test_invalid_ip_kept_labelled(self):
        s = summ(report([rec("not-an-ip", 3)]))
        self.assertTrue(s["sources"][0]["ip"].startswith("invalid:"))

    def test_ipv6_normalised(self):
        s = summ(report([rec("2001:DB8:0:0:0:0:0:1", 3)]))
        self.assertEqual(s["sources"][0]["ip"], "2001:db8::1")

    def test_control_chars_in_org_cleaned(self):
        x = report(org="Evil\x1b[31mOrg").replace("\x1b", "")
        r = dr.parse_report(dr.parse_xml(x.encode()))
        self.assertNotIn("\x1b", r["org"])

    def test_clean_unprintable(self):
        self.assertNotIn("\x1b", dr.clean("a\x1bb"))

    def test_missing_metadata_defaults(self):
        r = dr.parse_report(dr.parse_xml(b"<feedback></feedback>"))
        self.assertEqual(r["org"], "(unknown)")
        self.assertEqual(r["records"], [])


class SafetyTests(TmpCase):
    def test_doctype_rejected(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b'<!DOCTYPE feedback [<!ENTITY a "x">]><feedback>&a;</feedback>')

    def test_billion_laughs_rejected_fast(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
                b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
                b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>'
                b'<feedback>&lol3;</feedback>')
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(bomb)

    def test_lowercase_doctype_rejected(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b"<!doctype feedback><feedback/>")

    def test_entity_only_rejected(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b'<feedback><!ENTITY x "y"></feedback>')

    def test_doctype_with_whitespace_rejected(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b"<! DOCTYPE feedback><feedback/>")

    def test_utf16_doctype_rejected(self):
        raw = ('<?xml version="1.0"?><!DOCTYPE f [<!ENTITY a "b">]><feedback/>').encode("utf-16")
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(raw)

    def test_utf16_no_bom_doctype_rejected(self):
        raw = ('<!DOCTYPE f><feedback/>').encode("utf-16-le")
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(raw)

    def test_doctype_in_gzip_rejected(self):
        p = self.write("a.xml.gz", gzip.compress(b"<!DOCTYPE x><feedback/>"))
        reports, errors = dr.load_reports([p])
        self.assertEqual(reports, [])
        self.assertTrue(errors)

    def test_binary_garbage(self):
        p = self.write("g.xml", os.urandom(3000))
        reports, errors = dr.load_reports([p])
        self.assertEqual(reports, [])
        self.assertTrue(errors)

    def test_nul_bytes(self):
        with self.assertRaises(dr.ReportError):
            dr.parse_xml(b"<feedback>\x00</feedback>")

    def test_deeply_nested_no_crash(self):
        x = b"<feedback>" + b"<a>" * 100000 + b"</a>" * 100000 + b"</feedback>"
        try:
            dr.parse_xml(x)
        except dr.ReportError:
            pass

    def test_gzip_bomb_capped(self):
        old = dr.MAX_XML
        dr.MAX_XML = 10000
        self.addCleanup(setattr, dr, "MAX_XML", old)
        with self.assertRaises(dr.ReportError):
            dr.unpack(gzip.compress(b"<feedback>" + b"a" * 100000 + b"</feedback>"))

    def test_zip_bomb_capped(self):
        old = dr.MAX_XML
        dr.MAX_XML = 10000
        self.addCleanup(setattr, dr, "MAX_XML", old)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("r.xml", b"<feedback>" + b"a" * 100000 + b"</feedback>")
        with self.assertRaises(dr.ReportError):
            dr.unpack(buf.getvalue())

    def test_zip_too_many_members(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for i in range(dr.MAX_ZIP_MEMBERS + 1):
                z.writestr("r%d.xml" % i, "<feedback/>")
        with self.assertRaises(dr.ReportError):
            dr.unpack(buf.getvalue())

    def test_corrupt_gzip(self):
        with self.assertRaises(dr.ReportError):
            dr.unpack(b"\x1f\x8b" + b"junkjunkjunk")

    def test_corrupt_zip(self):
        with self.assertRaises(dr.ReportError):
            dr.unpack(b"PK\x03\x04junkjunkjunkjunk")

    def test_zip_without_xml(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("readme.txt", "hello")
        with self.assertRaises(dr.ReportError):
            dr.unpack(buf.getvalue())

    def test_zip_path_traversal_name_harmless(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("../../evil.xml", report())
        self.assertEqual(len(dr.unpack(buf.getvalue())), 1)
        self.assertFalse(os.path.exists(os.path.join(self.d.name, "..", "..", "evil.xml")))

    def test_encrypted_zip_member_error(self):
        # flag bit 0 set marks a member encrypted; reading must fail cleanly
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            zi = zipfile.ZipInfo("r.xml")
            z.writestr(zi, report())
        raw = bytearray(buf.getvalue())
        raw[6] |= 1
        i = raw.find(b"PK\x01\x02")
        raw[i + 8] |= 1
        with self.assertRaises(dr.ReportError):
            dr.unpack(bytes(raw))

    def test_file_too_big(self):
        old = dr.MAX_COMPRESSED
        dr.MAX_COMPRESSED = 100
        self.addCleanup(setattr, dr, "MAX_COMPRESSED", old)
        p = self.write("big.xml", "<feedback>" + "a" * 500 + "</feedback>")
        reports, errors = dr.load_reports([p])
        self.assertTrue(errors)

    def test_directory_is_error(self):
        reports, errors = dr.load_reports([self.d.name])
        self.assertTrue(errors)

    def test_missing_file(self):
        reports, errors = dr.load_reports([os.path.join(self.d.name, "nope.xml")])
        self.assertTrue(errors)

    def test_symlink_ok(self):
        p = self.write("r.xml", report())
        link = os.path.join(self.d.name, "l.xml")
        os.symlink(p, link)
        reports, errors = dr.load_reports([link])
        self.assertEqual(len(reports), 1)

    def test_control_chars_in_filename(self):
        reports, errors = dr.load_reports([os.path.join(self.d.name, "a\x1bb.xml")])
        self.assertTrue(errors)
        self.assertNotIn("\x1b", errors[0])


class FormatTests(TmpCase):
    def test_plain(self):
        reports, _ = dr.load_reports([self.write("r.xml", report())])
        self.assertEqual(len(reports), 1)

    def test_gzip(self):
        reports, _ = dr.load_reports([self.write("r.xml.gz", gzip.compress(report().encode()))])
        self.assertEqual(len(reports), 1)

    def test_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.xml", report(org="One"))
            z.writestr("b.xml", report(org="Two"))
        reports, _ = dr.load_reports([self.write("r.zip", buf.getvalue())])
        self.assertEqual({r["org"] for r in reports}, {"One", "Two"})

    def test_detect_by_content_not_extension(self):
        reports, _ = dr.load_reports([self.write("r.xml", gzip.compress(report().encode()))])
        self.assertEqual(len(reports), 1)

    def test_utf8_bom(self):
        reports, _ = dr.load_reports([self.write("r.xml", b"\xef\xbb\xbf" + report().encode())])
        self.assertEqual(len(reports), 1)

    def test_utf16(self):
        reports, _ = dr.load_reports([self.write("r.xml", report().encode("utf-16"))])
        self.assertEqual(len(reports), 1)


class SummaryTests(unittest.TestCase):
    def test_totals_and_rate(self):
        s = summ(report())
        self.assertEqual(s["total_messages"], 105)
        self.assertEqual(s["dmarc_pass"], 100)
        self.assertEqual(s["dmarc_fail"], 5)
        self.assertAlmostEqual(s["pass_rate"], 95.24)

    def test_date_range(self):
        s = summ(report())
        self.assertEqual(s["date_begin"], "2026-01-01 00:00 UTC")
        self.assertEqual(s["date_end"], "2026-01-01 23:59 UTC")

    def test_dispositions(self):
        self.assertEqual(summ(report())["dispositions"], {"none": 100, "reject": 5})

    def test_dmarc_pass_with_one_aligned(self):
        s = summ(report([rec("192.0.2.1", 4, dkim="fail", spf="pass")]))
        self.assertEqual(s["dmarc_pass"], 4)
        self.assertEqual(s["spf_aligned_rate"], 100.0)
        self.assertEqual(s["dkim_aligned_rate"], 0.0)

    def test_per_ip_aggregation(self):
        s = summ(report([rec("192.0.2.1", 4), rec("192.0.2.1", 6)]))
        self.assertEqual(len(s["sources"]), 1)
        self.assertEqual(s["sources"][0]["messages"], 10)

    def test_sorted_by_volume(self):
        s = summ(report([rec("192.0.2.1", 1), rec("192.0.2.2", 50), rec("192.0.2.3", 7)]))
        self.assertEqual([x["ip"] for x in s["sources"]], ["192.0.2.2", "192.0.2.3", "192.0.2.1"])

    def test_failing_sources_listed(self):
        s = summ(report())
        self.assertEqual([x["ip"] for x in s["failing_sources"]], ["198.51.100.7"])

    def test_suspicious_verdict(self):
        s = summ(report())
        self.assertEqual(s["failing_sources"][0]["verdict"], "suspicious")

    def test_misaligned_legit_verdict(self):
        s = summ(report([rec("203.0.113.9", 20, dkim="fail", spf="fail", dkim_auth="pass", spf_auth="pass")]))
        self.assertEqual(s["failing_sources"][0]["verdict"], "misaligned-legit?")

    def test_no_failures(self):
        s = summ(report([rec("192.0.2.1", 5)]))
        self.assertEqual(s["failing_sources"], [])
        self.assertEqual(s["pass_rate"], 100.0)

    def test_empty_report_zero_division(self):
        s = summ(report([]))
        self.assertEqual(s["total_messages"], 0)
        self.assertEqual(s["pass_rate"], 0.0)

    def test_combine_reports(self):
        a = dr.parse_report(dr.parse_xml(report([rec("192.0.2.1", 10)], org="A", begin=1000, end=2000).encode()))
        b = dr.parse_report(dr.parse_xml(report([rec("192.0.2.1", 5, "quarantine", "fail", "fail")], org="B", begin=500, end=3000).encode()))
        s = dr.summarise([a, b])
        self.assertEqual(s["reports"], 2)
        self.assertEqual(s["total_messages"], 15)
        self.assertEqual(s["sources"][0]["reporters"], ["A", "B"])
        self.assertEqual(s["sources"][0]["dispositions"], {"none": 10, "quarantine": 5})
        self.assertEqual(s["date_begin"], dr.iso(500))
        self.assertEqual(s["date_end"], dr.iso(3000))

    def test_invalid_timestamp(self):
        self.assertEqual(dr.iso(10 ** 30), "invalid")

    def test_render_text_contents(self):
        s = summ(report())
        t = dr.render_text(s, [], 10)
        self.assertIn("198.51.100.7", t)
        self.assertIn("suspicious", t)
        self.assertIn("95.24%", t)

    def test_render_top_truncates(self):
        s = summ(report([rec("192.0.2.%d" % i, i) for i in range(1, 8)]))
        t = dr.render_text(s, [], 3)
        self.assertIn("4 more source(s)", t)


class CliTests(TmpCase):
    def test_exit_1_on_failures(self):
        rc, out, _ = run_cli([self.write("r.xml", report())])
        self.assertEqual(rc, 1)
        self.assertIn("Failing sources", out)

    def test_exit_0_clean(self):
        rc, out, _ = run_cli([self.write("r.xml", report([rec("192.0.2.1", 5)]))])
        self.assertEqual(rc, 0)
        self.assertIn("No failing sources", out)

    def test_exit_2_bad_input(self):
        rc, _, err = run_cli([self.write("r.xml", "not xml")])
        self.assertEqual(rc, 2)
        self.assertIn("dmarc-report:", err)

    def test_exit_2_no_args(self):
        rc, _, _ = run_cli([])
        self.assertEqual(rc, 2)

    def test_exit_2_bad_top(self):
        rc, _, _ = run_cli(["--top", "0", self.write("r.xml", report())])
        self.assertEqual(rc, 2)

    def test_json(self):
        rc, out, _ = run_cli(["--json", self.write("r.xml", report())])
        doc = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["total_messages"], 105)
        self.assertEqual(doc["sources_total"], 2)

    def test_json_top(self):
        _, out, _ = run_cli(["--json", "--top", "1", self.write("r.xml", report())])
        doc = json.loads(out)
        self.assertEqual(len(doc["sources"]), 1)
        self.assertEqual(doc["sources_total"], 2)

    def test_json_error(self):
        rc, out, _ = run_cli(["--json", self.write("r.xml", "x")])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["reports"], 0)

    def test_multiple_files_with_one_bad(self):
        good = self.write("a.xml", report([rec("192.0.2.1", 5)]))
        bad = self.write("b.xml", "<!DOCTYPE x><feedback/>")
        rc, out, _ = run_cli([good, bad])
        self.assertEqual(rc, 0)
        self.assertIn("error: b.xml", out)

    def test_two_files_combined(self):
        a = self.write("a.xml", report([rec("192.0.2.1", 5)], org="A"))
        b = self.write("b.xml", report([rec("192.0.2.1", 7)], org="B"))
        _, out, _ = run_cli(["--json", a, b])
        self.assertEqual(json.loads(out)["total_messages"], 12)

    def test_no_network_modules(self):
        with open(dr.__file__) as f:
            src = f.read()
        for mod in ("import socket", "urllib.request", "http.client"):
            self.assertNotIn(mod, src)


if __name__ == "__main__":
    unittest.main()
