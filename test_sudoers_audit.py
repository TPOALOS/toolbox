import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

import sudoers_audit as sa

GOOD_DEFAULTS = 'Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\nDefaults secure_path="/usr/sbin:/usr/bin"\n'


def audit(text, defaults="no", fragment=False, **kw):
    a = sa.Auditor(use_stat=kw.pop("use_stat", False), defaults_mode=defaults, **kw)
    a.add_text("t", text, fragment)
    a.run()
    return a


def ids(a):
    return [f["id"] for f in a.findings]


def sev(a, fid):
    return [f["severity"] for f in a.findings if f["id"] == fid]


def run_cli(argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old = sa.sys.stdin
    if stdin is not None:
        class FakeIn:
            buffer = io.BytesIO(stdin)
        sa.sys.stdin = FakeIn()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = sa.main(argv)
            except SystemExit as e:
                code = e.code
    finally:
        sa.sys.stdin = old
    return code, out.getvalue(), err.getvalue()


class TestNopasswd(unittest.TestCase):
    def test_nopasswd_all_user(self):
        a = audit("alice ALL=(ALL) NOPASSWD: ALL\n")
        self.assertIn("NOPASSWD-ALL", ids(a))
        self.assertEqual(sev(a, "NOPASSWD-ALL"), ["high"])

    def test_nopasswd_all_group(self):
        self.assertIn("NOPASSWD-ALL", ids(audit("%devs ALL=(ALL:ALL) NOPASSWD:ALL\n")))

    def test_root_is_ignored(self):
        self.assertEqual(ids(audit("root ALL=(ALL:ALL) ALL\n")), [])

    def test_root_nopasswd_ignored(self):
        self.assertNotIn("NOPASSWD-ALL", ids(audit("root ALL=(ALL) NOPASSWD: ALL\n")))

    def test_passwd_tag_resets(self):
        a = audit("alice ALL=(ALL) NOPASSWD: /bin/true, PASSWD: ALL\n")
        self.assertNotIn("NOPASSWD-ALL", ids(a))
        self.assertIn("FULL-ROOT-USER", ids(a))

    def test_nopasswd_is_sticky(self):
        a = audit("alice ALL=(ALL) NOPASSWD: /bin/true, ALL\n")
        self.assertIn("NOPASSWD-ALL", ids(a))


class TestFullRoot(unittest.TestCase):
    def test_all_users(self):
        a = audit("ALL ALL=(ALL) ALL\n")
        self.assertEqual(sev(a, "FULL-ROOT-ALL-USERS"), ["high"])

    def test_admin_group_info(self):
        a = audit("%sudo ALL=(ALL:ALL) ALL\n")
        self.assertEqual(sev(a, "FULL-ROOT-ADMIN-GROUP"), ["info"])

    def test_other_group_medium(self):
        self.assertEqual(sev(audit("%staff ALL=(ALL) ALL\n"), "FULL-ROOT-GROUP"), ["medium"])

    def test_named_user_low(self):
        self.assertEqual(sev(audit("bob ALL=(ALL) ALL\n"), "FULL-ROOT-USER"), ["low"])

    def test_user_alias_resolved(self):
        a = audit("User_Alias ADM = alice, %ops\nADM ALL=(ALL) ALL\n")
        self.assertIn("FULL-ROOT-USER", ids(a))
        self.assertIn("FULL-ROOT-GROUP", ids(a))

    def test_runas_non_root_not_full_root(self):
        self.assertNotIn("FULL-ROOT-USER", ids(audit("bob ALL=(postgres) ALL\n")))

    def test_cmnd_alias_all(self):
        a = audit("Cmnd_Alias EVERYTHING = ALL\nbob ALL=(ALL) EVERYTHING\n")
        self.assertIn("FULL-ROOT-USER", ids(a))


class TestCommands(unittest.TestCase):
    def test_wildcard_args(self):
        a = audit("bob ALL=(root) /usr/bin/ls /var/log/*\n")
        self.assertIn("WILDCARD-ARGS", ids(a))

    def test_wildcard_path(self):
        a = audit("bob ALL=(root) /usr/local/bin/*\n")
        self.assertEqual(sev(a, "WILDCARD-PATH"), ["high"])

    def test_escaped_star_not_wildcard(self):
        self.assertNotIn("WILDCARD-ARGS", ids(audit("bob ALL=(root) /usr/bin/ls /var/log/a\\*\n")))

    def test_dir_commands(self):
        self.assertIn("DIR-COMMANDS", ids(audit("bob ALL=(root) /usr/local/sbin/\n")))

    def test_relative_command(self):
        self.assertIn("RELATIVE-CMD", ids(audit("bob ALL=(root) reboot\n")))

    def test_tmp_command(self):
        self.assertEqual(sev(audit("bob ALL=(root) /tmp/job.sh\n"), "CMD-IN-USER-LOCATION"), ["high"])

    def test_home_command(self):
        self.assertEqual(sev(audit("bob ALL=(root) /home/bob/bin/job\n"), "CMD-IN-USER-LOCATION"), ["medium"])

    def test_negated_command(self):
        self.assertIn("NEGATED-CMD", ids(audit("bob ALL=(root) /usr/bin/apt, !/usr/bin/su\n")))

    def test_digest_prefix_stripped(self):
        a = audit("bob ALL=(root) sha256:abcd1234 /usr/bin/vim\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))

    def test_sudoedit_wildcard(self):
        self.assertIn("WILDCARD-ARGS", ids(audit("bob ALL=(root) sudoedit /etc/nginx/*\n")))

    def test_sudoedit_fixed_clean(self):
        self.assertEqual(ids(audit("bob ALL=(root) sudoedit /etc/hosts\n")), [])

    def test_setenv_tag(self):
        self.assertIn("SETENV-TAG", ids(audit("bob ALL=(root) SETENV: /usr/bin/ls\n")))

    def test_multi_host_segments(self):
        a = audit("bob web1=(root) /usr/bin/ls : db1=(root) NOPASSWD: ALL\n")
        self.assertIn("NOPASSWD-ALL", ids(a))


class TestShellEscape(unittest.TestCase):
    def check(self, cmd, fid, severity=None):
        a = audit("bob ALL=(root) %s\n" % cmd)
        self.assertIn(fid, ids(a), cmd)
        if severity:
            self.assertEqual(sev(a, fid), [severity])

    def test_vim(self):
        self.check("/usr/bin/vim", "SHELL-ESCAPE-EDITOR", "high")

    def test_vim_fixed_args_still_high(self):
        self.check("/usr/bin/vim /etc/hosts", "SHELL-ESCAPE-EDITOR", "high")

    def test_less(self):
        self.check("/usr/bin/less /var/log/syslog", "SHELL-ESCAPE-PAGER", "high")

    def test_bash(self):
        self.check("/bin/bash", "SHELL-ESCAPE-SHELL", "high")

    def test_python_versioned(self):
        self.check("/usr/bin/python3.11", "SHELL-ESCAPE-INTERPRETER", "high")

    def test_python_fixed_script_medium(self):
        self.check("/usr/bin/python3 /opt/job.py", "SHELL-ESCAPE-INTERPRETER", "medium")

    def test_find(self):
        self.check("/usr/bin/find", "SHELL-ESCAPE-EXEC-WRAPPER", "high")

    def test_env(self):
        self.check("/usr/bin/env", "SHELL-ESCAPE-EXEC-WRAPPER")

    def test_awk(self):
        self.check("/usr/bin/awk", "SHELL-ESCAPE-INTERPRETER")

    def test_tar_unrestricted(self):
        self.check("/bin/tar", "SHELL-ESCAPE-TOOL-EXEC", "medium")

    def test_cp_unrestricted(self):
        self.check("/bin/cp", "SHELL-ESCAPE-FILE-WRITE", "medium")

    def test_cat_wildcard(self):
        self.check("/bin/cat /var/log/*", "SHELL-ESCAPE-FILE-READ")

    def test_harmless_command_clean(self):
        self.assertEqual(ids(audit("bob ALL=(root) /usr/bin/systemctl-nothing\n")), [])

    def test_noexec_note(self):
        a = audit("bob ALL=(root) NOEXEC: /usr/bin/vim\n")
        msg = [f["message"] for f in a.findings if f["id"] == "SHELL-ESCAPE-EDITOR"][0]
        self.assertIn("NOEXEC", msg)

    def test_via_alias_named(self):
        a = audit("Cmnd_Alias ED = /usr/bin/nano\nbob ALL=(root) ED\n")
        msg = [f["message"] for f in a.findings if f["id"] == "SHELL-ESCAPE-EDITOR"][0]
        self.assertIn("alias ED", msg)


class TestDefaults(unittest.TestCase):
    def test_missing_defaults_reported(self):
        a = audit("root ALL=(ALL) ALL\n", defaults="yes")
        for i in ("USE-PTY-MISSING", "LOGFILE-MISSING", "SECURE-PATH-MISSING"):
            self.assertIn(i, ids(a))

    def test_good_defaults_clean(self):
        a = audit(GOOD_DEFAULTS, defaults="yes")
        self.assertEqual(ids(a), [])

    def test_auto_skips_fragment(self):
        a = audit("bob ALL=(root) /bin/true\n", defaults="auto", fragment=True)
        self.assertNotIn("SECURE-PATH-MISSING", ids(a))

    def test_auto_checks_main(self):
        a = audit("bob ALL=(root) /bin/true\n", defaults="auto")
        self.assertIn("SECURE-PATH-MISSING", ids(a))

    def test_scoped_defaults_do_not_count(self):
        a = audit("Defaults:bob use_pty\n", defaults="yes")
        self.assertIn("USE-PTY-MISSING", ids(a))

    def test_use_pty_disabled(self):
        self.assertIn("USE-PTY-DISABLED", ids(audit("Defaults !use_pty\n")))

    def test_no_authenticate(self):
        a = audit("Defaults !authenticate\n")
        self.assertEqual(sev(a, "NO-AUTHENTICATE"), ["high"])

    def test_no_authenticate_scoped(self):
        self.assertIn("NO-AUTHENTICATE", ids(audit("Defaults:deploy !authenticate\n")))

    def test_env_keep_ld_preload(self):
        a = audit('Defaults env_keep += "LD_PRELOAD EDITOR"\n')
        self.assertEqual(sorted(sev(a, "ENV-KEEP-RISK")), ["high", "medium"])

    def test_env_keep_path(self):
        self.assertIn("high", sev(audit("Defaults env_keep += PATH\n"), "ENV-KEEP-RISK"))

    def test_env_keep_benign(self):
        self.assertNotIn("ENV-KEEP-RISK", ids(audit('Defaults env_keep += "COLORS DISPLAY"\n')))

    def test_no_env_reset(self):
        self.assertEqual(sev(audit("Defaults !env_reset\n"), "NO-ENV-RESET"), ["high"])

    def test_secure_path_relative(self):
        self.assertIn("SECURE-PATH-RELATIVE", ids(audit('Defaults secure_path="/usr/bin:."\n')))

    def test_timestamp_never(self):
        self.assertIn("TIMESTAMP-NEVER-EXPIRES", ids(audit("Defaults timestamp_timeout=-1\n")))

    def test_setenv_default(self):
        self.assertIn("SETENV-DEFAULT", ids(audit("Defaults setenv\n")))

    def test_multiple_defaults_on_line(self):
        a = audit("Defaults !authenticate, !env_reset\n")
        self.assertIn("NO-AUTHENTICATE", ids(a))
        self.assertIn("NO-ENV-RESET", ids(a))


class TestAliasesAndSyntax(unittest.TestCase):
    def test_unused_alias(self):
        self.assertIn("UNUSED-ALIAS", ids(audit("Cmnd_Alias X = /bin/true\n")))

    def test_used_alias_not_unused(self):
        a = audit("Cmnd_Alias X = /bin/true\nbob ALL=(root) X\n")
        self.assertNotIn("UNUSED-ALIAS", ids(a))

    def test_undefined_alias(self):
        self.assertIn("UNDEFINED-ALIAS", ids(audit("bob ALL=(root) MISSING_CMDS\n")))

    def test_alias_redefined(self):
        a = audit("Cmnd_Alias X = /bin/a\nCmnd_Alias X = /bin/b\n")
        self.assertIn("ALIAS-REDEFINED", ids(a))

    def test_alias_cycle(self):
        a = audit("Cmnd_Alias A = B\nCmnd_Alias B = A\nbob ALL=(root) A\n")
        self.assertIn("ALIAS-CYCLE", ids(a))

    def test_nested_alias(self):
        a = audit("Cmnd_Alias INNER = /usr/bin/vim\nCmnd_Alias OUTER = INNER, /bin/true\nbob ALL=(root) OUTER\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))

    def test_multi_alias_one_line(self):
        a = audit("Cmnd_Alias A = /bin/a : B = /usr/bin/vim\nbob ALL=(root) B\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))

    def test_bad_alias_name(self):
        self.assertIn("BAD-ALIAS-NAME", ids(audit("Cmnd_Alias lower = /bin/a\n")))

    def test_cmd_alias_spelling(self):
        a = audit("Cmd_Alias X = /usr/bin/vim\nbob ALL=(root) X\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))

    def test_negated_alias(self):
        a = audit("Cmnd_Alias BAD = /bin/su\nbob ALL=(root) /bin/ls, !BAD\n")
        self.assertIn("NEGATED-CMD", ids(a))

    def test_continuation_flagged(self):
        a = audit("bob ALL=(root) /bin/true, \\\n /bin/false\n")
        self.assertIn("CONTINUATION", ids(a))

    def test_continuation_joins_lines(self):
        a = audit("bob ALL=(root) /bin/true, \\\n /usr/bin/vim\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))

    def test_trailing_backslash_at_eof(self):
        self.assertIn("TRAILING-BACKSLASH", ids(audit("bob ALL=(root) /bin/true \\")))

    def test_unbalanced_paren(self):
        self.assertIn("SYNTAX-ERROR", ids(audit("bob ALL=(root /bin/true\n")))

    def test_unbalanced_quote(self):
        self.assertIn("SYNTAX-ERROR", ids(audit('Defaults logfile="/var/log/x\n')))

    def test_garbage_line(self):
        self.assertIn("SYNTAX-ERROR", ids(audit("this is not sudoers\n")))

    def test_stray_comma(self):
        self.assertIn("SYNTAX-ERROR", ids(audit("bob ALL=(root) /bin/true,\n")))

    def test_comments_ignored(self):
        self.assertEqual(ids(audit("# bob ALL=(ALL) NOPASSWD: ALL\n")), [])

    def test_trailing_comment_stripped(self):
        a = audit("bob ALL=(root) /bin/true # NOPASSWD: ALL\n")
        self.assertEqual(ids(a), [])

    def test_uid_user_not_comment(self):
        self.assertIn("FULL-ROOT-USER", ids(audit("#1000 ALL=(ALL) ALL\n")))

    def test_comment_backslash(self):
        self.assertIn("COMMENT-BACKSLASH", ids(audit("# note \\\nbob ALL=(root) /bin/true\n")))

    def test_crlf(self):
        self.assertIn("CRLF", ids(audit("bob ALL=(root) /bin/true\r\n")))

    def test_control_chars(self):
        self.assertIn("CONTROL-CHARS", ids(audit("bob ALL=(root) /bin/tr\x1bue\n")))

    def test_non_ascii(self):
        self.assertIn("NON-ASCII", ids(audit("bоb ALL=(root) /bin/true\n")))

    def test_line_too_long(self):
        self.assertIn("LINE-TOO-LONG", ids(audit("bob ALL=(root) /bin/" + "a" * 5000 + "\n")))

    def test_escaped_comma_in_command(self):
        a = audit("bob ALL=(root) /bin/echo a\\,b, /usr/bin/vim\n")
        self.assertIn("SHELL-ESCAPE-EDITOR", ids(a))


class TestIncludes(unittest.TestCase):
    def test_include_reported(self):
        a = audit("#include /etc/sudoers.local\n")
        self.assertIn("INCLUDE", ids(a))

    def test_at_include(self):
        self.assertIn("INCLUDE", ids(audit("@includedir /etc/sudoers.d\n")))

    def test_include_tmp(self):
        self.assertEqual(sev(audit("#include /tmp/x\n"), "INCLUDE-USER-WRITABLE"), ["high"])

    def test_space_after_hash_is_comment(self):
        self.assertEqual(ids(audit("# include /tmp/x\n")), [])


class TestFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text, mode=0o440, binary=False):
        p = os.path.join(self.d, name)
        with open(p, "wb" if binary else "w") as f:
            f.write(text)
        os.chmod(p, mode)
        return p

    def test_file_world_writable(self):
        p = self.write("sudoers", GOOD_DEFAULTS, 0o666)
        a = sa.Auditor(use_stat=True)
        a.load_file(p)
        self.assertIn("FILE-WRITABLE", ids(a))

    def test_file_mode_0644(self):
        p = self.write("sudoers", GOOD_DEFAULTS, 0o644)
        a = sa.Auditor(use_stat=True)
        a.load_file(p)
        self.assertIn("FILE-MODE", ids(a))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "needs non-root")
    def test_file_owner_not_root(self):
        p = self.write("sudoers", GOOD_DEFAULTS, 0o440)
        a = sa.Auditor(use_stat=True)
        a.load_file(p)
        self.assertIn("FILE-OWNER", ids(a))

    def test_no_stat_skips(self):
        p = self.write("sudoers", GOOD_DEFAULTS, 0o666)
        a = sa.Auditor(use_stat=False)
        a.load_file(p)
        self.assertNotIn("FILE-WRITABLE", ids(a))

    def test_cmd_world_writable_on_disk(self):
        script = self.write("job.sh", "x", 0o777)
        a = sa.Auditor(use_stat=True)
        a.add_text("t", "bob ALL=(root) %s\n" % script, False)
        a.run()
        self.assertEqual(sev(a, "CMD-WRITABLE"), ["high"])

    def test_cmd_nonexistent_path_no_crash(self):
        a = sa.Auditor(use_stat=True)
        a.add_text("t", "bob ALL=(root) /nonexistent/zzz\n", False)
        a.run()
        self.assertNotIn("CMD-WRITABLE", ids(a))

    def test_dir_ignored_names(self):
        self.write("good", "bob ALL=(root) /bin/true\n")
        self.write("bad.conf", "bob ALL=(ALL) ALL\n")
        self.write("backup~", "bob ALL=(ALL) ALL\n")
        a = sa.Auditor(use_stat=False)
        a.load_dir(self.d)
        a.run()
        self.assertEqual(ids(a).count("DIR-FILE-IGNORED"), 2)
        self.assertEqual(len(a.files), 1)

    def test_dir_fragment_no_missing_defaults(self):
        self.write("good", "bob ALL=(root) /bin/true\n")
        a = sa.Auditor(use_stat=False)
        a.load_dir(self.d)
        a.run()
        self.assertNotIn("SECURE-PATH-MISSING", ids(a))

    def test_dir_writable(self):
        os.chmod(self.d, 0o777)
        a = sa.Auditor(use_stat=True)
        a.load_dir(self.d)
        self.assertIn("DIR-WRITABLE", ids(a))

    def test_binary_file_rejected(self):
        p = self.write("bin", b"\x00\x01\x02\xff", binary=True)
        a = sa.Auditor(use_stat=False)
        a.load_file(p)
        self.assertTrue(a.errors)
        self.assertEqual(a.files, [])

    def test_bad_encoding_flagged(self):
        p = self.write("enc", b"bob ALL=(root) /bin/true # \xff\xfe\n", binary=True)
        a = sa.Auditor(use_stat=False)
        a.load_file(p)
        self.assertIn("BAD-ENCODING", ids(a))

    def test_size_cap(self):
        p = self.write("big", "# " + "a" * 2000 + "\n")
        a = sa.Auditor(use_stat=False, max_size=100)
        a.load_file(p)
        self.assertTrue(a.errors)

    def test_missing_file_error(self):
        a = sa.Auditor(use_stat=False)
        a.load_file(os.path.join(self.d, "nope"))
        self.assertTrue(a.errors)

    def test_fifo_skipped(self):
        p = os.path.join(self.d, "fifo")
        os.mkfifo(p)
        a = sa.Auditor(use_stat=False)
        a.load_file(p)
        self.assertTrue(a.errors)

    def test_symlink_loop_no_crash(self):
        p = os.path.join(self.d, "loop")
        os.symlink(p, p)
        a = sa.Auditor(use_stat=False)
        a.load_file(p)
        self.assertTrue(a.errors)

    def test_symlink_noted(self):
        t = self.write("real", "bob ALL=(root) /bin/true\n")
        l = os.path.join(self.d, "link")
        os.symlink(t, l)
        a = sa.Auditor(use_stat=False)
        a.load_file(l)
        self.assertIn("FILE-SYMLINK", ids(a))

    def test_follow_includes(self):
        inc = self.write("extra", "carol ALL=(ALL) NOPASSWD: ALL\n")
        main = self.write("main", "#include %s\n" % inc)
        a = sa.Auditor(use_stat=False, follow_includes=True)
        a.load_file(main)
        a.run()
        self.assertIn("NOPASSWD-ALL", ids(a))

    def test_not_following_by_default(self):
        inc = self.write("extra", "carol ALL=(ALL) NOPASSWD: ALL\n")
        main = self.write("main", "#include %s\n" % inc)
        a = sa.Auditor(use_stat=False)
        a.load_file(main)
        a.run()
        self.assertNotIn("NOPASSWD-ALL", ids(a))

    def test_include_cycle_terminates(self):
        a_path = os.path.join(self.d, "a")
        b_path = os.path.join(self.d, "b")
        self.write("a", "#include %s\n" % b_path)
        self.write("b", "#include %s\n" % a_path)
        a = sa.Auditor(use_stat=False, follow_includes=True)
        a.load_file(a_path)
        a.run()
        self.assertEqual(len(a.files), 2)

    def test_control_char_filename_sanitised(self):
        p = self.write("evil\x1b[31m", "bob ALL=(ALL) NOPASSWD: ALL\n")
        a = sa.Auditor(use_stat=False)
        a.load_dir(self.d)
        a.run()
        rep = sa.build_report(a, "info")
        self.assertNotIn("\x1b", sa.render_text(rep))


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, 0o440)
        return p

    def test_clean_exit_0(self):
        p = self.w("sudoers", GOOD_DEFAULTS + "root ALL=(ALL:ALL) ALL\n")
        code, out, _ = run_cli(["--no-stat", p])
        self.assertEqual(code, 0, out)

    def test_findings_exit_1(self):
        p = self.w("sudoers", "bob ALL=(ALL) NOPASSWD: ALL\n")
        code, out, _ = run_cli(["--no-stat", p])
        self.assertEqual(code, 1)
        self.assertIn("NOPASSWD-ALL", out)

    def test_missing_file_exit_2(self):
        code, out, err = run_cli(["--no-stat", os.path.join(self.d, "nope")])
        self.assertEqual(code, 2)

    def test_bad_usage_exit_2(self):
        code, _, _ = run_cli(["--bogus-flag"])
        self.assertEqual(code, 2)

    def test_fail_on_high(self):
        p = self.w("sudoers", GOOD_DEFAULTS + "bob ALL=(ALL) ALL\n")
        code, _, _ = run_cli(["--no-stat", "--fail-on", "high", p])
        self.assertEqual(code, 0)

    def test_json_output(self):
        p = self.w("sudoers", "bob ALL=(ALL) NOPASSWD: ALL\n")
        code, out, _ = run_cli(["--no-stat", "--json", p])
        data = json.loads(out)
        self.assertEqual(data["tool"], "sudoers-audit")
        self.assertTrue(any(f["id"] == "NOPASSWD-ALL" for f in data["findings"]))
        self.assertEqual(data["summary"]["high"], len([f for f in data["findings"] if f["severity"] == "high"]))

    def test_stdin(self):
        code, out, _ = run_cli(["--no-stat", "-"], stdin=b"bob ALL=(ALL) NOPASSWD: ALL\n")
        self.assertEqual(code, 1)
        self.assertIn("<stdin>", out)

    def test_dir_option(self):
        sub = os.path.join(self.d, "sudoers.d")
        os.mkdir(sub)
        with open(os.path.join(sub, "x"), "w") as f:
            f.write("bob ALL=(ALL) NOPASSWD: ALL\n")
        code, out, _ = run_cli(["--no-stat", "--dir", sub])
        self.assertEqual(code, 1)

    def test_min_severity_filters(self):
        p = self.w("sudoers", GOOD_DEFAULTS + "Cmnd_Alias X = /bin/true\n")
        code, out, _ = run_cli(["--no-stat", "--min-severity", "medium", p])
        self.assertNotIn("UNUSED-ALIAS", out)

    def test_binary_input_exit_2(self):
        p = os.path.join(self.d, "bin")
        with open(p, "wb") as f:
            f.write(b"\x00\x00")
        code, _, _ = run_cli(["--no-stat", p])
        self.assertEqual(code, 2)

    def test_bad_max_size(self):
        code, _, _ = run_cli(["--max-size", "0", "x"])
        self.assertEqual(code, 2)

    def test_does_not_execute_content(self):
        marker = os.path.join(self.d, "marker")
        p = self.w("sudoers", "bob ALL=(root) /bin/touch %s; $(touch %s)\n" % (marker, marker))
        run_cli(["--no-stat", p])
        self.assertFalse(os.path.exists(marker))


class TestHelpers(unittest.TestCase):
    def test_clean_escapes_controls(self):
        self.assertEqual(sa.clean("a\x1bb"), "a\\x1bb")

    def test_clean_bidi(self):
        self.assertNotIn("‮", sa.clean("a‮b"))

    def test_clean_truncates(self):
        self.assertTrue(len(sa.clean("a" * 1000, 50)) < 60)

    def test_split_top_respects_parens_quotes(self):
        self.assertEqual(sa.split_top('(a, b) c, "d, e", f', ","), ["(a, b) c", '"d, e"', "f"])

    def test_strip_comment_keeps_quoted_hash(self):
        self.assertEqual(sa.strip_comment('Defaults x="a#b" # c').strip(), 'Defaults x="a#b"')

    def test_fuzz_random_lines_no_crash(self):
        import random
        rnd = random.Random(7)
        alphabet = list("ALL=()!:,\\\"# \tNOPASSWD/binvim%+*?[]\n\x00\x1b‮")
        for _ in range(300):
            txt = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 120)))
            a = sa.Auditor(use_stat=False)
            a.add_text("fuzz", txt, False)
            a.run()


if __name__ == "__main__":
    unittest.main()
