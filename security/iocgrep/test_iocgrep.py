import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import iocgrep as ig

HERE = os.path.dirname(os.path.abspath(__file__))


def matcher_for(lines, exact=False):
    inds = [ig.parse_indicator(l) for l in lines]
    return ig.Matcher(inds, exact=exact)


def hits(m, line):
    return sorted(set((i.kind, i.value, t) for i, s, e, t in m.scan_line(line)))


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="iocgrep-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data, mode="w"):
        p = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(data, bytes):
            mode = "wb"
        with open(p, mode) as fh:
            fh.write(data)
        return p

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = ig.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()


class RefangTests(unittest.TestCase):
    def test_hxxp(self):
        self.assertEqual(ig.refang("hxxp://example[.]com/a"), "http://example.com/a")

    def test_hxxps(self):
        self.assertEqual(ig.refang("hxxps://example.com"), "https://example.com")

    def test_ip_defang(self):
        self.assertEqual(ig.refang("192[.]0.2[.]1"), "192.0.2.1")

    def test_dot_word_and_at(self):
        self.assertEqual(ig.refang("user[at]example(dot)com"), "user@example.com")

    def test_scheme_defang(self):
        self.assertEqual(ig.refang("hxxp[:]//example.com"), "http://example.com")
        self.assertEqual(ig.refang("example[.]com[/]x"), "example.com/x")


class ParseTests(unittest.TestCase):
    def test_kinds(self):
        P = ig.parse_indicator
        self.assertEqual(P("192.0.2.1").kind, "ip")
        self.assertEqual(P("2001:db8::1").kind, "ip")
        self.assertEqual(P("192.0.2.0/24").kind, "cidr")
        self.assertEqual(P("2001:db8::/32").kind, "cidr")
        self.assertEqual(P("Example.COM").value, "example.com")
        self.assertEqual(P("hxxp://Example[.]com/Path").kind, "url")
        self.assertEqual(P("a@Example.com").value, "a@example.com")
        self.assertEqual(P("d41d8cd98f00b204e9800998ecf8427e").kind, "md5")
        self.assertEqual(P("da39a3ee5e6b4b0d3255bfef95601890afd80709").kind, "sha1")
        self.assertEqual(P("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").kind, "sha256")

    def test_type_prefix(self):
        self.assertEqual(ig.parse_indicator("domain:example.com").kind, "domain")
        self.assertEqual(ig.parse_indicator("ip:192.0.2.1").kind, "ip")
        self.assertEqual(ig.parse_indicator("hash:d41d8cd98f00b204e9800998ecf8427e").kind, "md5")
        self.assertEqual(ig.parse_indicator("url:example.com/x").value, "http://example.com/x")

    def test_prefix_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            ig.parse_indicator("ip:example.com")
        with self.assertRaises(ValueError):
            ig.parse_indicator("md5:abcd")

    def test_ipv6_not_taken_as_prefix(self):
        self.assertEqual(ig.parse_indicator("fe80::1").kind, "ip")
        self.assertEqual(ig.parse_indicator("2001:db8::1").value, "2001:db8::1")

    def test_invalid(self):
        for bad in ["999.1.1.1", "localhost", "example", "192.0.2.01", "-bad-.example.com", "a@b", "x" * 5000]:
            with self.assertRaises(ValueError, msg=bad):
                ig.parse_indicator(bad)

    def test_cidr_non_strict(self):
        self.assertEqual(ig.parse_indicator("192.0.2.5/24").value, "192.0.2.0/24")

    def test_wildcard_domain(self):
        self.assertEqual(ig.parse_indicator("*.example.com").value, "example.com")

    def test_load_file(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "ioc.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("﻿# comment\n\n192.0.2.1  # c2\nexample[.]com\nbogus value!\n192.0.2.1\nhxxp://example[.]com/x\n")
            inds, skipped = ig.load_indicators(p)
            self.assertEqual([(i.kind, i.value) for i in inds],
                             [("ip", "192.0.2.1"), ("domain", "example.com"), ("url", "http://example.com/x")])
            self.assertEqual(len(skipped), 1)
        finally:
            shutil.rmtree(d)


class IPMatchTests(unittest.TestCase):
    def test_token_boundary(self):
        m = matcher_for(["1.2.3.4"])
        self.assertTrue(hits(m, "conn from 1.2.3.4 port 22"))
        self.assertFalse(hits(m, "conn from 11.2.3.45 port 22"))
        self.assertFalse(hits(m, "11.2.3.4"))
        self.assertFalse(hits(m, "1.2.3.45"))
        self.assertFalse(hits(m, "1.2.3.4.5"))
        self.assertFalse(hits(m, "9.1.2.3.4"))
        self.assertFalse(hits(m, "v1.2.3.4rc"))

    def test_boundary_punctuation(self):
        m = matcher_for(["1.2.3.4"])
        for line in ["ip=1.2.3.4,", "[1.2.3.4]:80", "(1.2.3.4)", "1.2.3.4:443", "end 1.2.3.4.", "src=1.2.3.4/32"]:
            self.assertTrue(hits(m, line), line)

    def test_cidr(self):
        m = matcher_for(["198.51.100.0/24"])
        self.assertTrue(hits(m, "x 198.51.100.77 y"))
        self.assertFalse(hits(m, "x 198.51.101.1 y"))
        self.assertFalse(hits(m, "x 198.51.100.256 y"))

    def test_leading_zero_not_matched(self):
        m = matcher_for(["192.0.2.1"])
        self.assertFalse(hits(m, "192.0.2.01"))

    def test_ipv6_forms(self):
        m = matcher_for(["2001:db8::1"])
        self.assertTrue(hits(m, "from 2001:db8::1 ok"))
        self.assertTrue(hits(m, "from [2001:0db8:0000:0000:0000:0000:0000:0001]:443"))
        self.assertTrue(hits(m, "addr: 2001:DB8::1."))
        self.assertFalse(hits(m, "from 2001:db8::10 ok"))
        self.assertFalse(hits(m, "from 2001:db8::1g ok"))

    def test_ipv6_cidr_and_mapped(self):
        m = matcher_for(["2001:db8::/32", "192.0.2.9"])
        self.assertTrue(hits(m, "peer 2001:db8:abcd::5"))
        self.assertTrue(hits(m, "peer ::ffff:192.0.2.9"))
        self.assertFalse(hits(m, "peer 2001:db9::5"))

    def test_time_not_ipv6(self):
        m = matcher_for(["2001:db8::1"])
        self.assertFalse(hits(m, "at 12:34:56 something"))


class OtherMatchTests(unittest.TestCase):
    def test_domain_subdomain(self):
        m = matcher_for(["example.com"])
        self.assertTrue(hits(m, "GET host=www.Example.com done"))
        self.assertTrue(hits(m, "a.b.example.com"))
        self.assertTrue(hits(m, "example.com."))
        self.assertFalse(hits(m, "notexample.com"))
        self.assertFalse(hits(m, "example.com.evil.test"))
        self.assertFalse(hits(m, "example.community"))

    def test_domain_exact(self):
        m = matcher_for(["example.com"], exact=True)
        self.assertTrue(hits(m, "example.com"))
        self.assertFalse(hits(m, "www.example.com"))

    def test_url_match(self):
        m = matcher_for(["hxxp://example[.]com/payload.bin"])
        self.assertTrue(hits(m, "GET http://EXAMPLE.com/payload.bin 200"))
        self.assertTrue(hits(m, "GET example.com/payload.bin?x=1"))
        self.assertFalse(hits(m, "http://example.com/payload.binx"))
        self.assertFalse(hits(m, "http://example.com/payload.bin.old"))
        self.assertFalse(hits(m, "http://evilexample.com/payload.bin"))

    def test_url_with_port_and_sentence_end(self):
        m = matcher_for(["http://example.com:8080/a"])
        self.assertTrue(hits(m, "see http://example.com:8080/a."))

    def test_email(self):
        m = matcher_for(["Bad@example.com"])
        self.assertTrue(hits(m, "from <bad@example.com>"))
        self.assertFalse(hits(m, "from xbad@example.com"))
        self.assertFalse(hits(m, "from bad@example.com.evil.test"))

    def test_hash_boundaries(self):
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        m = matcher_for([md5])
        self.assertTrue(hits(m, "md5=" + md5.upper()))
        self.assertFalse(hits(m, md5 + "00"))
        self.assertFalse(hits(m, "0" + md5))

    def test_sha256_in_line(self):
        h = hashlib.sha256(b"x").hexdigest()
        m = matcher_for([h])
        self.assertTrue(hits(m, "sha256:%s file" % h))

    def test_overlapping_indicators_both_reported(self):
        m = matcher_for(["192.0.2.1", "192.0.2.0/24"])
        self.assertEqual(len(m.scan_line("192.0.2.1")), 2)


class RedactTests(unittest.TestCase):
    def test_kv(self):
        self.assertNotIn("hunter2", ig.redact("login password=hunter2 ok"))
        self.assertNotIn("abc123", ig.redact("token: abc123 x"))

    def test_bearer_jwt_userinfo(self):
        self.assertNotIn("abcdefghijk", ig.redact("Authorization: Bearer abcdefghijk"))
        self.assertNotIn("sekret", ig.redact("http://user:sekret@example.com/"))  # secretscan:ignore
        self.assertIn("***jwt***", ig.redact("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.sig"))

    def test_email_masked_unless_indicator(self):
        self.assertEqual(ig.redact("a.b@example.com"), "a***@example.com")
        self.assertEqual(ig.redact("a.b@example.com", {"a.b@example.com"}), "a.b@example.com")

    def test_sanitize(self):
        self.assertEqual(ig.sanitize("a\x1b[31mb\x00"), "a\\x1b[31mb\\x00")
        self.assertEqual(ig.sanitize("x\udcff"), "x\\udcff")


class ScanTests(TmpCase):
    def ioc(self, text="192.0.2.1\nexample.com\n"):
        return self.write("ioc.txt", text)

    def test_basic_hit_and_exit(self):
        ioc = self.ioc()
        # upper case: tempfile names are lower case, so the secret cannot appear in the path by chance
        self.write("logs/a.log", "ok\nconn 192.0.2.1 token=SECRETVALUE\nfoo\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "logs"))
        self.assertEqual(code, 1)
        self.assertIn("a.log:2: ip 192.0.2.1", out)
        self.assertNotIn("SECRETVALUE", out.split("Summary")[0])

    def test_no_hit_exit0(self):
        ioc = self.ioc()
        self.write("a.log", "nothing here 11.0.2.1\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"))
        self.assertEqual(code, 0)
        self.assertIn("0 of 2 indicators matched", out)

    def test_json(self):
        ioc = self.ioc()
        self.write("a.log", "x www.example.com y\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"), "--json")
        self.assertEqual(code, 1)
        rep = json.loads(out)
        self.assertEqual(rep["hits"][0]["indicator"], "example.com")
        self.assertEqual(rep["hits"][0]["match"], "www.example.com")
        self.assertEqual(rep["hits"][0]["line"], 1)
        self.assertEqual(rep["summary"]["hits"], 1)
        self.assertEqual([i["hits"] for i in rep["indicators"]], [0, 1])

    def test_gzip(self):
        ioc = self.ioc()
        p = os.path.join(self.tmp, "a.log.gz")
        with gzip.open(p, "wb") as fh:
            fh.write(b"line\nbad 192.0.2.1\n")
        code, out, err = self.cli(ioc, p, "--json")
        rep = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(rep["summary"]["files_gzip"], 1)

    def test_gzip_by_magic_not_extension(self):
        ioc = self.ioc()
        p = os.path.join(self.tmp, "noext")
        with gzip.open(p, "wb") as fh:
            fh.write(b"192.0.2.1\n")
        self.assertEqual(self.cli(ioc, p)[0], 1)

    def test_corrupt_gzip_no_crash(self):
        ioc = self.ioc()
        p = os.path.join(self.tmp, "bad.gz")
        with open(p, "wb") as fh:
            fh.write(b"\x1f\x8b\x08\x00garbage-garbage-garbage")
        code, out, err = self.cli(ioc, p, "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["errors"])

    def test_truncated_gzip_keeps_hits(self):
        ioc = self.ioc()
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb") as g:
            g.write(b"192.0.2.1\n" + os.urandom(20000).hex().encode() + b"\n")
        p = self.write("t.gz", buf.getvalue()[:-30])
        code, out, err = self.cli(ioc, p)
        self.assertEqual(code, 1)

    def test_binary_skipped(self):
        ioc = self.ioc()
        self.write("blob.bin", b"\x00\x01\x02 192.0.2.1 \x00")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "blob.bin"), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["files_binary"], 1)

    def test_size_cap(self):
        ioc = self.ioc()
        self.write("big.log", ("x" * 99 + "\n") * 20000 + "192.0.2.1\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "big.log"), "--max-size", "1", "--json")
        rep = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(rep["summary"]["files_truncated"], 1)
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "big.log"), "--json")
        self.assertEqual(code, 1)

    def test_gzip_bomb_capped(self):
        ioc = self.ioc()
        p = os.path.join(self.tmp, "bomb.gz")
        with gzip.open(p, "wb") as fh:
            for _ in range(30):
                fh.write(b"a" * 1000000 + b"\n")
        code, out, err = self.cli(ioc, p, "--max-size", "1", "--json")
        self.assertEqual(json.loads(out)["summary"]["files_truncated"], 1)

    def test_symlinks_not_followed(self):
        ioc = self.ioc()
        real = self.write("outside/secret.log", "192.0.2.1\n")
        os.makedirs(os.path.join(self.tmp, "scan"))
        os.symlink(real, os.path.join(self.tmp, "scan", "link.log"))
        os.symlink(os.path.join(self.tmp, "outside"), os.path.join(self.tmp, "scan", "dirlink"))
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "scan"), "--json")
        rep = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(rep["summary"]["symlinks_skipped"], 2)

    def test_symlink_argument_not_followed(self):
        ioc = self.ioc()
        real = self.write("real.log", "192.0.2.1\n")
        link = os.path.join(self.tmp, "l.log")
        os.symlink(real, link)
        self.assertEqual(self.cli(ioc, link)[0], 0)

    def test_fifo_skipped_not_hung(self):
        ioc = self.ioc()
        d = os.path.join(self.tmp, "d")
        os.makedirs(d)
        os.mkfifo(os.path.join(d, "pipe"))
        self.write("d/a.log", "192.0.2.1\n")
        code, out, err = self.cli(ioc, d, "--json")
        self.assertEqual(code, 1)

    def test_control_chars_and_bad_encoding(self):
        ioc = self.ioc()
        self.write("a.log", b"\xff\xfe junk \x1b[2J 192.0.2.1 \x07 \xc3\x28\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"))
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)

    def test_weird_filename(self):
        ioc = self.ioc()
        self.write("we\x1b[31mird\nname.log", "192.0.2.1\n")
        code, out, err = self.cli(ioc, self.tmp, "--json")
        self.assertEqual(code, 1)
        code, out, err = self.cli(ioc, self.tmp)
        self.assertNotIn("\x1b", out)

    def test_long_line(self):
        ioc = self.ioc()
        self.write("a.log", "A" * 3000000 + " 192.0.2.1\nnext 192.0.2.1\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"), "--json")
        rep = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(sorted(h["line"] for h in rep["hits"]), [1, 2])

    def test_crlf_and_no_trailing_newline(self):
        ioc = self.ioc()
        self.write("a.log", b"a\r\n192.0.2.1\r\nlast 192.0.2.1")
        rep = json.loads(self.cli(ioc, os.path.join(self.tmp, "a.log"), "--json")[1])
        self.assertEqual([h["line"] for h in rep["hits"]], [2, 3])

    def test_indicator_file_not_scanned(self):
        ioc = self.ioc()
        code, out, err = self.cli(ioc, self.tmp)
        self.assertEqual(code, 0)

    def test_max_hits_listing(self):
        ioc = self.ioc()
        self.write("a.log", "".join("192.0.2.1 line%d\n" % i for i in range(50)))
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"), "--max-hits", "5", "--json")
        rep = json.loads(out)
        self.assertEqual(len(rep["hits"]), 5)
        self.assertEqual(rep["summary"]["hits"], 50)
        self.assertTrue(rep["summary"]["hits_listing_truncated"])

    def test_context_zero(self):
        ioc = self.ioc()
        self.write("a.log", "x 192.0.2.1 y\n")
        rep = json.loads(self.cli(ioc, os.path.join(self.tmp, "a.log"), "--json", "--context", "0")[1])
        self.assertNotIn("snippet", rep["hits"][0])

    def test_exact_flag(self):
        ioc = self.write("e.txt", "example.com\n")
        self.write("a.log", "www.example.com\n")
        self.assertEqual(self.cli(ioc, os.path.join(self.tmp, "a.log"))[0], 1)
        self.assertEqual(self.cli(ioc, os.path.join(self.tmp, "a.log"), "--exact")[0], 0)

    def test_multiple_indicator_kinds_one_line(self):
        ioc = self.write("e.txt", "192.0.2.1\nexample.com\nbad@example.com\n")
        self.write("a.log", "192.0.2.1 bad@example.com\n")
        rep = json.loads(self.cli(ioc, os.path.join(self.tmp, "a.log"), "--json")[1])
        self.assertEqual(rep["summary"]["hits"], 3)

    def test_empty_file(self):
        ioc = self.ioc()
        self.write("empty.log", b"")
        self.assertEqual(self.cli(ioc, os.path.join(self.tmp, "empty.log"))[0], 0)


class HashFileTests(TmpCase):
    def test_hash_hit(self):
        data = b"synthetic sample content"
        self.write("tree/sub/sample.dat", data)
        self.write("tree/other.dat", b"other")
        ioc = self.write("ioc.txt", "sha256:%s\nmd5:%s\n" % (hashlib.sha256(data).hexdigest(), hashlib.md5(b"zzz").hexdigest()))
        code, out, err = self.cli(ioc, "--hash-files", os.path.join(self.tmp, "tree"), "--json")
        rep = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(len(rep["hash_hits"]), 1)
        self.assertTrue(rep["hash_hits"][0]["file"].endswith("sample.dat"))
        self.assertEqual(rep["summary"]["files_hashed"], 2)

    def test_hash_miss(self):
        self.write("tree/a", b"a")
        ioc = self.write("ioc.txt", hashlib.sha1(b"b").hexdigest() + "\n")
        self.assertEqual(self.cli(ioc, "--hash-files", os.path.join(self.tmp, "tree"))[0], 0)

    def test_hash_requires_hash_indicators(self):
        self.write("tree/a", b"a")
        ioc = self.write("ioc.txt", "192.0.2.1\n")
        self.assertEqual(self.cli(ioc, "--hash-files", os.path.join(self.tmp, "tree"))[0], 2)

    def test_hash_size_cap(self):
        data = b"x" * 3000000
        self.write("tree/big", data)
        ioc = self.write("ioc.txt", hashlib.md5(data).hexdigest() + "\n")
        code, out, err = self.cli(ioc, "--hash-files", os.path.join(self.tmp, "tree"), "--max-hash-size", "1", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["hash_files_skipped_size"], 1)

    def test_hash_does_not_follow_symlink(self):
        data = b"payload"
        self.write("outside/p", data)
        os.makedirs(os.path.join(self.tmp, "tree"))
        os.symlink(os.path.join(self.tmp, "outside", "p"), os.path.join(self.tmp, "tree", "l"))
        ioc = self.write("ioc.txt", hashlib.md5(data).hexdigest() + "\n")
        self.assertEqual(self.cli(ioc, "--hash-files", os.path.join(self.tmp, "tree"))[0], 0)

    def test_hash_and_scan_together(self):
        data = b"payload"
        self.write("tree/p", data)
        self.write("logs/a.log", "seen %s\n" % hashlib.md5(data).hexdigest())
        ioc = self.write("ioc.txt", hashlib.md5(data).hexdigest() + "\n")
        rep = json.loads(self.cli(ioc, os.path.join(self.tmp, "logs"), "--hash-files", os.path.join(self.tmp, "tree"), "--json")[1])
        self.assertEqual(rep["summary"]["hits"], 2)


class CliErrorTests(TmpCase):
    def test_missing_indicator_file(self):
        self.assertEqual(self.cli(os.path.join(self.tmp, "nope"), self.tmp)[0], 2)

    def test_no_valid_indicators(self):
        ioc = self.write("ioc.txt", "# only comments\nnot an indicator!\n")
        self.assertEqual(self.cli(ioc, self.tmp)[0], 2)

    def test_missing_scan_path(self):
        ioc = self.write("ioc.txt", "192.0.2.1\n")
        self.assertEqual(self.cli(ioc, os.path.join(self.tmp, "missing"))[0], 2)

    def test_no_paths(self):
        ioc = self.write("ioc.txt", "192.0.2.1\n")
        self.assertEqual(self.cli(ioc)[0], 2)

    def test_bad_limits(self):
        ioc = self.write("ioc.txt", "192.0.2.1\n")
        self.assertEqual(self.cli(ioc, self.tmp, "--max-size", "0")[0], 2)

    def test_skipped_indicator_warning(self):
        ioc = self.write("ioc.txt", "192.0.2.1\n!!!\n")
        self.write("a.log", "none\n")
        code, out, err = self.cli(ioc, os.path.join(self.tmp, "a.log"))
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)

    def test_subprocess_entry(self):
        ioc = self.write("ioc.txt", "192.0.2.1\n")
        log = self.write("a.log", "192.0.2.1\n")
        r = subprocess.run([sys.executable, os.path.join(HERE, "iocgrep.py"), ioc, log],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("a.log:1", r.stdout)


if __name__ == "__main__":
    unittest.main()
