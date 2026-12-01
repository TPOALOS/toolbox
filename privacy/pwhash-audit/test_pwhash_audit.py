import base64
import contextlib
import io
import json
import os
import stat
import tempfile
import unittest

import pwhash_audit as pa

B = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
NOW = 1767225600  # 2026-01-01
TODAY = NOW // 86400


def s(n, seed=0):
    return "".join(B[(i * 7 + seed) % 64] for i in range(n))


SHA512 = "$6$saltsalt$" + s(86, 1)
SHA512_R = "$6$rounds=1000$saltsalt$" + s(86, 2)
SHA256 = "$5$saltsalt$" + s(43, 1)
BCRYPT12 = "$2b$12$" + s(53, 3)
BCRYPT04 = "$2y$04$" + s(53, 4)
MD5 = "$1$abcdefgh$" + s(22, 5)
YES = "$y$j9T$" + s(22, 6) + "$" + s(43, 7)
APR1 = "$apr1$abcdefgh$" + s(22, 5)
SHA_B64 = base64.b64encode(b"x" * 20).decode()
SSHA_B64 = base64.b64encode(b"x" * 20 + b"salt").decode()
ARGON = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$" + s(43, 2)


def shadow_line(user, h, last=TODAY - 10, mx="90"):
    return "%s:%s:%s:0:%s:7:::" % (user, h, last, mx)


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def write(self, name, text, mode=0o600, raw=False):
        p = os.path.join(self.td.name, name)
        with open(p, "wb" if raw else "w") as f:
            f.write(text)
        os.chmod(p, mode)
        return p

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = pa.main(["--now", str(NOW)] + list(args))
        return rc, out.getvalue(), err.getvalue()

    def report(self, *args):
        rc, out, _ = self.run_cli("--json", *args)
        return rc, json.loads(out)

    def codes(self, rep, user=None):
        return [f["code"] for f in rep["findings"] if user is None or f["user"] == user]


class TestClassify(unittest.TestCase):
    def test_sha512(self):
        d = pa.classify(SHA512)
        self.assertEqual((d["scheme"], d["status"], d["valid"]), ("sha512-crypt", "hash", True))

    def test_sha256(self):
        self.assertEqual(pa.classify(SHA256)["scheme"], "sha256-crypt")

    def test_rounds_parsed(self):
        self.assertEqual(pa.classify(SHA512_R)["params"]["rounds"], 1000)

    def test_md5crypt(self):
        d = pa.classify(MD5)
        self.assertEqual((d["scheme"], d["rating"]), ("md5-crypt", "weak"))

    def test_yescrypt(self):
        self.assertEqual(pa.classify(YES)["scheme"], "yescrypt")

    def test_bcrypt_cost(self):
        d = pa.classify(BCRYPT12)
        self.assertEqual((d["scheme"], d["params"]["cost"]), ("bcrypt", 12))

    def test_bcrypt_2a_2y(self):
        self.assertEqual(pa.classify("$2a$10$" + s(53))["scheme"], "bcrypt")
        self.assertEqual(pa.classify("$2y$10$" + s(53))["scheme"], "bcrypt")

    def test_bcrypt_2x_broken(self):
        self.assertEqual(pa.classify("$2x$10$" + s(53))["rating"], "broken")

    def test_apr1(self):
        self.assertEqual(pa.classify(APR1)["scheme"], "apr1-md5")

    def test_sha_unsalted(self):
        d = pa.classify("{SHA}" + SHA_B64)
        self.assertEqual((d["scheme"], d["valid"], d["salted"]), ("sha1-unsalted", True, False))

    def test_ssha(self):
        d = pa.classify("{SSHA}" + SSHA_B64)
        self.assertEqual((d["scheme"], d["valid"]), ("sha1-salted", True))

    def test_des(self):
        self.assertEqual(pa.classify(s(13))["scheme"], "des-crypt")

    def test_argon2(self):
        d = pa.classify(ARGON)
        self.assertEqual((d["scheme"], d["params"]["memory_kib"]), ("argon2id", 65536))

    def test_scrypt(self):
        self.assertEqual(pa.classify("$7$" + s(40))["scheme"], "scrypt")

    def test_locked_variants(self):
        for v in ("!", "*", "!!", "!*", "*LK*", "NP"):
            self.assertEqual(pa.classify(v)["status"], "locked", v)

    def test_locked_with_hash(self):
        d = pa.classify("!" + SHA512)
        self.assertEqual((d["status"], d["scheme"]), ("locked-hash", "sha512-crypt"))

    def test_empty(self):
        self.assertEqual(pa.classify("")["status"], "empty")

    def test_placeholder(self):
        self.assertEqual(pa.classify("x")["status"], "placeholder")

    def test_malformed_bcrypt(self):
        d = pa.classify("$2b$12$short")
        self.assertFalse(d["valid"])

    def test_mask_has_no_secret(self):
        d = pa.classify(SHA512)
        self.assertEqual(pa.mask_of(d), "$6$****")
        self.assertNotIn("saltsalt", pa.mask_of(d))


class TestEsc(unittest.TestCase):
    def test_control_chars(self):
        self.assertEqual(pa.esc("a\x1b[31mb\nc"), "a\\x1b[31mb\\x0ac")

    def test_bidi(self):
        self.assertNotIn("\u202e", pa.esc("x\u202ey"))

    def test_length_cap(self):
        self.assertLessEqual(len(pa.esc("a" * 500)), pa.MAX_NAME)


class TestShadow(Base):
    def audit(self, lines, *extra, mode=0o600):
        p = self.write("shadow", "\n".join(lines) + "\n", mode)
        return self.report(p, "--no-stat", *extra)

    def test_empty_password_critical(self):
        rc, rep = self.audit([shadow_line("guest", "")])
        self.assertEqual(rc, 1)
        self.assertIn("empty-password", self.codes(rep, "guest"))
        self.assertEqual(rep["findings"][0]["severity"], "critical")

    def test_clean_file_exit_0(self):
        rc, rep = self.audit([shadow_line("alice", YES, mx="90"), shadow_line("nobody", "*")])
        self.assertEqual(rc, 0, rep["findings"])

    def test_md5_flagged(self):
        _, rep = self.audit([shadow_line("a", MD5)])
        self.assertIn("weak-scheme", self.codes(rep))

    def test_des_flagged_high(self):
        _, rep = self.audit([shadow_line("a", s(13))])
        f = [x for x in rep["findings"] if x["code"] == "broken-scheme"][0]
        self.assertEqual(f["severity"], "high")

    def test_low_bcrypt_cost(self):
        _, rep = self.audit([shadow_line("a", BCRYPT04)])
        self.assertIn("low-bcrypt-cost", self.codes(rep))

    def test_bcrypt_cost_option(self):
        _, rep = self.audit([shadow_line("a", BCRYPT12)], "--min-bcrypt-cost", "13")
        self.assertIn("low-bcrypt-cost", self.codes(rep))

    def test_low_rounds(self):
        _, rep = self.audit([shadow_line("a", SHA512_R)])
        self.assertIn("low-rounds", self.codes(rep))

    def test_default_rounds_not_flagged(self):
        _, rep = self.audit([shadow_line("a", SHA512)])
        self.assertNotIn("low-rounds", self.codes(rep))

    def test_duplicate_hash_across_users(self):
        _, rep = self.audit([shadow_line("a", SHA512), shadow_line("b", SHA512), shadow_line("c", YES)])
        d = [f for f in rep["findings"] if f["code"] == "duplicate-hash"]
        self.assertEqual(len(d), 1)
        self.assertIn("a, b", d[0]["message"])

    def test_duplicate_does_not_print_hash(self):
        _, rep = self.audit([shadow_line("a", SHA512), shadow_line("b", SHA512)])
        blob = json.dumps(rep)
        self.assertNotIn(SHA512, blob)
        self.assertNotIn(s(86, 1)[:20], blob)
        self.assertNotIn("saltsalt", blob)

    def test_text_output_never_has_hash(self):
        p = self.write("shadow", shadow_line("a", SHA512) + "\n" + shadow_line("b", BCRYPT12) + "\n")
        rc, out, err = self.run_cli("--list", p)
        for h in (SHA512, BCRYPT12, s(86, 1)[:16], s(53, 3)[:16]):
            self.assertNotIn(h, out + err)

    def test_locked_duplicate_counts_but_no_strength(self):
        _, rep = self.audit([shadow_line("a", "!" + MD5)])
        self.assertNotIn("weak-scheme", self.codes(rep))
        self.assertIn("locked-hash-retained", self.codes(rep))

    def test_root_with_hash(self):
        _, rep = self.audit([shadow_line("root", SHA512)])
        self.assertIn("root-has-hash", self.codes(rep))

    def test_root_locked_ok(self):
        rc, rep = self.audit([shadow_line("root", "*")])
        self.assertEqual(rc, 0)

    def test_service_account_named(self):
        _, rep = self.audit([shadow_line("www-data", SHA512)])
        self.assertIn("service-account-hash", self.codes(rep))

    def test_service_account_locked_fine(self):
        _, rep = self.audit([shadow_line("daemon", "*")])
        self.assertNotIn("service-account-hash", self.codes(rep))

    def test_passwd_uid_service(self):
        pw = self.write("passwd", "backupper:x:105:105::/var/b:/bin/sh\nuser:x:1001:1001::/home/u:/bin/bash\n")
        _, rep = self.audit([shadow_line("backupper", SHA512), shadow_line("user", YES)], "--passwd", pw)
        self.assertIn("service-account-hash", self.codes(rep, "backupper"))
        self.assertNotIn("service-account-hash", self.codes(rep, "user"))

    def test_passwd_uid0_nonroot(self):
        pw = self.write("passwd", "toor:x:0:0::/root:/bin/sh\n")
        _, rep = self.audit([shadow_line("toor", SHA512)], "--passwd", pw)
        self.assertIn("uid0-non-root", self.codes(rep))

    def test_lastchg_future(self):
        _, rep = self.audit([shadow_line("a", YES, last=TODAY + 400)])
        self.assertIn("lastchg-future", self.codes(rep))

    def test_never_expires(self):
        _, rep = self.audit([shadow_line("a", YES, mx="99999")])
        self.assertIn("never-expires", self.codes(rep))

    def test_old_password(self):
        _, rep = self.audit([shadow_line("a", YES, last=TODAY - 3000)])
        self.assertIn("password-old", self.codes(rep))

    def test_max_age_option(self):
        _, rep = self.audit([shadow_line("a", YES, last=TODAY - 100)], "--max-age-days", "30")
        self.assertIn("password-old", self.codes(rep))

    def test_lastchg_zero_info(self):
        _, rep = self.audit([shadow_line("a", YES, last=0)])
        self.assertIn("must-change", self.codes(rep))
        self.assertNotIn("password-old", self.codes(rep))

    def test_bad_age_field(self):
        _, rep = self.audit([shadow_line("a", YES, last="abc")])
        self.assertIn("bad-age-field", self.codes(rep))

    def test_duplicate_user(self):
        _, rep = self.audit([shadow_line("a", YES), shadow_line("a", BCRYPT12)])
        self.assertIn("duplicate-user", self.codes(rep))

    def test_malformed_line(self):
        _, rep = self.audit([shadow_line("a", YES), "garbage-without-colon"])
        self.assertIn("malformed-line", self.codes(rep))

    def test_nis_marker_skipped(self):
        rc, rep = self.audit([shadow_line("a", YES), "+::::::::"])
        self.assertEqual(rep["summary"]["accounts"], 1)

    def test_unknown_plaintext(self):
        _, rep = self.audit([shadow_line("a", "hunter2")])
        self.assertIn("plaintext-suspected", self.codes(rep))
        self.assertNotIn("hunter2", json.dumps(rep))

    def test_fail_on_threshold(self):
        p = self.write("shadow", shadow_line("a", MD5) + "\n")
        rc, _, _ = self.run_cli("--no-stat", "--fail-on", "critical", p)
        self.assertEqual(rc, 0)
        rc, _, _ = self.run_cli("--no-stat", "--fail-on", "medium", p)
        self.assertEqual(rc, 1)


class TestHtpasswd(Base):
    def audit(self, text, name=".htpasswd", *extra):
        p = self.write(name, text)
        return self.report(p, "--no-stat", *extra)

    def test_autodetect_htpasswd(self):
        _, rep = self.audit("u:" + APR1 + "\n")
        self.assertEqual(rep["files"][0]["format"], "htpasswd")

    def test_apr1_weak(self):
        _, rep = self.audit("u:" + APR1 + "\n")
        self.assertIn("weak-scheme", self.codes(rep))

    def test_sha_unsalted_and_duplicate(self):
        _, rep = self.audit("a:{SHA}%s\nb:{SHA}%s\n" % (SHA_B64, SHA_B64))
        c = self.codes(rep)
        self.assertIn("broken-scheme", c)
        self.assertIn("duplicate-hash", c)

    def test_bcrypt_htpasswd_clean(self):
        rc, rep = self.audit("a:" + BCRYPT12 + "\n")
        self.assertEqual(rc, 0)

    def test_plaintext(self):
        _, rep = self.audit("a:secret\n")
        self.assertIn("plaintext-suspected", self.codes(rep))

    def test_empty_htpasswd(self):
        _, rep = self.audit("a:\n")
        self.assertIn("empty-password", self.codes(rep))

    def test_generic_format(self):
        _, rep = self.audit("a:" + SHA512 + "\n", "creds.txt")
        self.assertEqual(rep["files"][0]["format"], "generic")

    def test_comments_and_blank(self):
        _, rep = self.audit("# c\n\na:" + BCRYPT12 + "\n")
        self.assertEqual(rep["summary"]["accounts"], 1)

    def test_duplicate_across_files(self):
        p1 = self.write("h1", "a:" + BCRYPT12 + "\n")
        p2 = self.write("h2", "b:" + BCRYPT12 + "\n")
        _, rep = self.report("--no-stat", p1, p2)
        self.assertIn("duplicate-hash", self.codes(rep))

    def test_ssha_weak(self):
        _, rep = self.audit("a:{SSHA}" + SSHA_B64 + "\n")
        self.assertIn("weak-scheme", self.codes(rep))

    def test_crlf_lines(self):
        _, rep = self.audit("a:" + BCRYPT12 + "\r\nb:" + MD5 + "\r\n")
        self.assertEqual(rep["summary"]["accounts"], 2)


class TestPerms(Base):
    def test_shadow_world_readable(self):
        p = self.write("shadow", shadow_line("a", YES) + "\n", 0o644)
        _, rep = self.report(p)
        self.assertIn("perm-world-access", self.codes(rep))

    def test_shadow_0640_not_world_flag(self):
        p = self.write("shadow", shadow_line("a", YES) + "\n", 0o640)
        _, rep = self.report(p)
        self.assertNotIn("perm-world-access", self.codes(rep))

    def test_shadow_group_writable(self):
        p = self.write("shadow", shadow_line("a", YES) + "\n", 0o660)
        _, rep = self.report(p)
        self.assertIn("perm-group-write", self.codes(rep))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "needs non-root")
    def test_owner_not_root(self):
        p = self.write("shadow", shadow_line("a", YES) + "\n", 0o600)
        _, rep = self.report(p)
        self.assertIn("owner-not-root", self.codes(rep))

    def test_htpasswd_world_writable(self):
        p = self.write(".htpasswd", "a:" + BCRYPT12 + "\n", 0o666)
        os.chmod(p, 0o666)
        _, rep = self.report(p)
        self.assertIn("perm-world-write", self.codes(rep))

    def test_htpasswd_world_read_low(self):
        p = self.write(".htpasswd", "a:" + BCRYPT12 + "\n", 0o644)
        _, rep = self.report(p)
        self.assertIn("perm-world-read", self.codes(rep))

    def test_no_stat_skips(self):
        p = self.write("shadow", shadow_line("a", YES) + "\n", 0o666)
        os.chmod(p, 0o666)
        _, rep = self.report(p, "--no-stat")
        self.assertFalse([c for c in self.codes(rep) if c.startswith(("perm", "owner"))])

    def test_symlink_followed_and_noted(self):
        p = self.write("real", "a:" + BCRYPT12 + "\n")
        ln = os.path.join(self.td.name, "link")
        os.symlink(p, ln)
        _, rep = self.report(ln)
        self.assertIn("symlink", self.codes(rep))
        self.assertEqual(rep["summary"]["accounts"], 1)


class TestHostile(Base):
    def test_binary_file_rejected(self):
        p = self.write("bin", b"\x00\x01\x02" * 100, raw=True)
        rc, out, err = self.run_cli(p)
        self.assertEqual(rc, 2)
        self.assertIn("binary", err)

    def test_missing_file(self):
        rc, _, _ = self.run_cli(os.path.join(self.td.name, "nope"))
        self.assertEqual(rc, 2)

    def test_directory_rejected(self):
        rc, _, err = self.run_cli(self.td.name)
        self.assertEqual(rc, 2)
        self.assertIn("not a regular file", err)

    def test_fifo_rejected(self):
        p = os.path.join(self.td.name, "fifo")
        os.mkfifo(p)
        rc, _, _ = self.run_cli(p)
        self.assertEqual(rc, 2)

    def test_bad_utf8(self):
        p = self.write("h", b"a:" + BCRYPT12.encode() + b"\n\xff\xfe:" + MD5.encode() + b"\n", raw=True)
        rc, rep = self.report("--no-stat", p)
        self.assertEqual(rep["summary"]["accounts"], 2)

    def test_control_chars_in_username_escaped(self):
        p = self.write("h", "ev\x1b[2Jil:" + MD5 + "\n")
        rc, out, _ = self.run_cli("--no-stat", "--list", p)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)

    def test_huge_line_skipped(self):
        p = self.write("h", "a:" + "A" * 100000 + "\nb:" + BCRYPT12 + "\n")
        _, rep = self.report("--no-stat", p)
        self.assertEqual(rep["summary"]["accounts"], 1)
        self.assertIn("malformed-line", self.codes(rep))

    def test_max_bytes_truncates(self):
        lines = "".join("u%d:%s\n" % (i, BCRYPT12) for i in range(200))
        p = self.write("h", lines)
        _, rep = self.report("--no-stat", "--max-bytes", "1000", p)
        self.assertIn("file-truncated", self.codes(rep))
        self.assertLess(rep["summary"]["accounts"], 200)

    def test_empty_file_clean(self):
        p = self.write("h", "")
        rc, rep = self.report("--no-stat", p)
        self.assertEqual(rc, 0)

    def test_empty_username(self):
        p = self.write("h", ":" + MD5 + "\n")
        _, rep = self.report("--no-stat", p)
        self.assertIn("malformed-line", self.codes(rep))

    def test_not_executed_shell_metachar(self):
        marker = os.path.join(self.td.name, "pwned")
        p = self.write("h", "$(touch %s):`touch %s`\n" % (marker, marker))
        self.run_cli("--no-stat", p)
        self.assertFalse(os.path.exists(marker))

    def test_bad_base64_sha(self):
        p = self.write(".htpasswd", "a:{SHA}!!!notbase64!!!\n")
        _, rep = self.report("--no-stat", p)
        self.assertIn("malformed-hash", self.codes(rep))


class TestCli(Base):
    def test_no_args_exit_2(self):
        rc, _, err = self.run_cli()
        self.assertEqual(rc, 2)

    def test_bad_flag_exit_2(self):
        rc, _, _ = self.run_cli("--nonsense", "x")
        self.assertEqual(rc, 2)

    def test_json_valid_and_shape(self):
        p = self.write("h", "a:" + MD5 + "\n")
        rc, rep = self.report("--no-stat", p)
        self.assertEqual(rep["tool"], "pwhash-audit")
        self.assertEqual(rc, 1)
        for k in ("files", "accounts", "findings", "summary", "errors"):
            self.assertIn(k, rep)

    def test_output_file_atomic_and_private(self):
        p = self.write("h", "a:" + MD5 + "\n")
        out = os.path.join(self.td.name, "report.json")
        rc, stdout, _ = self.run_cli("--json", "--no-stat", "--output", out, p)
        self.assertEqual(stdout, "")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        with open(out) as fh:
            json.load(fh)
        self.assertEqual([f for f in os.listdir(self.td.name) if f.startswith(".pwhash-audit-")], [])

    def test_stdin_dash(self):
        old = pa.sys.stdin
        try:
            pa.sys.stdin = io.TextIOWrapper(io.BytesIO(("a:" + MD5 + "\n").encode()))
            rc, rep = self.report("-")
        finally:
            pa.sys.stdin = old
        self.assertEqual(rc, 1)

    def test_one_bad_file_makes_exit_2(self):
        good = self.write("h", "a:" + YES + "\n")
        rc, rep = self.report("--no-stat", good, os.path.join(self.td.name, "missing"))
        self.assertEqual(rc, 2)
        self.assertEqual(len(rep["errors"]), 1)

    def test_bad_passwd_exit_2(self):
        good = self.write("h", "a:" + YES + "\n")
        rc, _, _ = self.run_cli("--passwd", os.path.join(self.td.name, "nope"), good)
        self.assertEqual(rc, 2)

    def test_fingerprints_differ_between_runs(self):
        p = self.write("h", "a:" + MD5 + "\n")
        _, r1 = self.report("--no-stat", p)
        _, r2 = self.report("--no-stat", p)
        self.assertNotEqual(r1["accounts"][0]["fp"], r2["accounts"][0]["fp"])

    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = pa.main(["--version"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
