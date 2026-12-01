import contextlib
import io
import json
import os
import tempfile
import unittest

import symlinkcheck as sc


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = sc.main(args)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        base = os.path.realpath(self._td.name)
        self.root = os.path.join(base, "tree")
        self.outside = os.path.join(base, "outside")
        self.home = os.path.join(base, "home")
        for d in (self.root, self.outside, os.path.join(self.home, ".ssh")):
            os.makedirs(d)
        with open(os.path.join(self.outside, "secret.txt"), "w") as f:
            f.write("x")
        with open(os.path.join(self.home, ".ssh", "id_fake"), "w") as f:
            f.write("fake")

    def link(self, name, target):
        p = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)
        return p

    def scan(self, **kw):
        kw.setdefault("home", self.home)
        return sc.scan(self.root, **kw)

    def kinds(self, res=None):
        res = res or self.scan()
        return sorted((f["path"], f["id"]) for f in res["findings"])

    def ids(self, res=None):
        return sorted(set(f["id"] for f in (res or self.scan())["findings"]))


class TestClean(Base):
    def test_empty_tree(self):
        self.assertEqual(self.scan()["findings"], [])

    def test_regular_files_only(self):
        open(os.path.join(self.root, "a"), "w").close()
        self.assertEqual(self.scan()["findings"], [])

    def test_internal_relative_link_ok(self):
        open(os.path.join(self.root, "a"), "w").close()
        self.link("b", "a")
        self.assertEqual(self.scan()["findings"], [])
        self.assertEqual(self.scan()["symlinks"], 1)

    def test_internal_absolute_link_ok(self):
        t = os.path.join(self.root, "a")
        open(t, "w").close()
        self.link("b", t)
        self.assertEqual(self.scan()["findings"], [])

    def test_internal_dir_link_ok(self):
        os.makedirs(os.path.join(self.root, "d"))
        self.link("dl", "d")
        self.assertEqual(self.scan()["findings"], [])

    def test_sibling_dir_link_ok(self):
        os.makedirs(os.path.join(self.root, "a"))
        os.makedirs(os.path.join(self.root, "b"))
        self.link("a/up", "../b")
        self.assertEqual(self.scan()["findings"], [])


class TestDangling(Base):
    def test_dangling_relative(self):
        self.link("x", "missing")
        self.assertEqual(self.kinds(), [("x", "dangling")])

    def test_dangling_severity_low(self):
        self.link("x", "missing")
        self.assertEqual(self.scan()["findings"][0]["severity"], "low")

    def test_dangling_absolute_inside(self):
        self.link("x", os.path.join(self.root, "nothere"))
        self.assertEqual(self.ids(), ["dangling"])

    def test_dangling_and_escaping(self):
        self.link("x", "/nonexistent-zone/file")
        self.assertEqual(self.ids(), ["dangling", "escape"])

    def test_empty_target_no_crash(self):
        # empty-string symlinks are rejected by most OSes; just ensure no crash on odd names
        self.link("weird name \t", "missing")
        self.assertEqual(self.ids(), ["dangling"])


class TestEscape(Base):
    def test_absolute_outside(self):
        self.link("x", os.path.join(self.outside, "secret.txt"))
        self.assertEqual(self.kinds(), [("x", "escape")])

    def test_dotdot_outside(self):
        self.link("x", "../outside/secret.txt")
        self.assertEqual(self.ids(), ["escape"])

    def test_dotdot_deep_outside(self):
        self.link("a/b/x", "../../../outside/secret.txt")
        self.assertEqual(self.ids(), ["escape"])

    def test_dotdot_that_returns_inside(self):
        os.makedirs(os.path.join(self.root, "d"))
        open(os.path.join(self.root, "d", "f"), "w").close()
        self.link("x", "../tree/d/f")
        self.assertEqual(self.scan()["findings"], [])

    def test_chain_escape_detected_via_realpath(self):
        self.link("a", "b")
        self.link("b", os.path.join(self.outside, "secret.txt"))
        paths = [p for p, k in self.kinds() if k == "escape"]
        self.assertEqual(paths, ["a", "b"])

    def test_escape_dir_not_descended(self):
        self.link("d", self.outside)
        res = self.scan()
        self.assertEqual(self.ids(res), ["escape"])
        # secret.txt in outside must not have been scanned
        self.assertEqual(res["scanned"], 1)

    def test_escape_severity_medium(self):
        self.link("x", self.outside)
        self.assertEqual(self.scan()["findings"][0]["severity"], "medium")

    def test_prefix_sibling_not_inside(self):
        sib = self.root + "-evil"
        os.makedirs(sib)
        self.link("x", sib)
        self.assertEqual(self.ids(), ["escape"])


class TestLoops(Base):
    def test_self_loop(self):
        self.link("x", "x")
        self.assertEqual(self.ids(), ["loop"])

    def test_two_cycle(self):
        self.link("a", "b")
        self.link("b", "a")
        self.assertEqual(self.ids(), ["loop"])
        self.assertEqual(len(self.scan()["findings"]), 2)

    def test_dir_points_to_parent(self):
        os.makedirs(os.path.join(self.root, "d"))
        self.link("d/up", "..")
        self.assertEqual(self.ids(), ["loop"])

    def test_dir_points_to_self_dir(self):
        os.makedirs(os.path.join(self.root, "d"))
        self.link("d/me", ".")
        self.assertEqual(self.ids(), ["loop"])

    def test_dir_points_to_root(self):
        self.link("d", self.root)
        self.assertEqual(self.ids(), ["loop"])

    def test_loop_terminates_quickly(self):
        os.makedirs(os.path.join(self.root, "a", "b"))
        self.link("a/b/back", "../..")
        res = self.scan()
        self.assertLessEqual(res["scanned"], 5)

    def test_loop_severity_medium(self):
        self.link("x", "x")
        self.assertEqual(self.scan()["findings"][0]["severity"], "medium")


class TestSensitive(Base):
    def test_home_ssh_dir(self):
        self.link("x", os.path.join(self.home, ".ssh"))
        self.assertIn("sensitive", self.ids())

    def test_home_ssh_file(self):
        self.link("x", os.path.join(self.home, ".ssh", "id_fake"))
        self.assertIn("sensitive", self.ids())

    def test_sensitive_severity_high(self):
        self.link("x", os.path.join(self.home, ".ssh"))
        f = [x for x in self.scan()["findings"] if x["id"] == "sensitive"][0]
        self.assertEqual(f["severity"], "high")

    def test_etc_shadow_dangling_still_sensitive(self):
        self.link("x", "/etc/shadow")
        self.assertIn("sensitive", self.ids())

    def test_etc_passwd(self):
        self.link("x", "/etc/passwd")
        self.assertIn("sensitive", self.ids())

    def test_dotdot_to_shadow(self):
        self.link("x", "../../../../../../../../etc/shadow")
        self.assertIn("sensitive", self.ids())

    def test_docker_sock(self):
        self.link("x", "/var/run/docker.sock")
        self.assertIn("sensitive", self.ids())

    def test_sensitive_match_function(self):
        self.assertEqual(sc.sensitive_match("/etc/shadow"), "/etc/shadow")
        self.assertEqual(sc.sensitive_match("/private/etc/shadow"), "/etc/shadow")
        self.assertEqual(sc.sensitive_match("/home/alice/.aws/credentials"), "~/.aws")
        self.assertEqual(sc.sensitive_match("/Users/bob/.ssh/id_rsa"), "~/.ssh")
        self.assertEqual(sc.sensitive_match("/proc/self/environ"), "/proc/*/environ")
        self.assertIsNone(sc.sensitive_match("/usr/share/doc"))
        self.assertIsNone(sc.sensitive_match("relative/path"))

    def test_not_sensitive_lookalike(self):
        self.assertIsNone(sc.sensitive_match("/etc/shadowy"))
        self.assertIsNone(sc.sensitive_match("/home/alice/.sshx/a"))

    def test_chain_to_ssh_detected(self):
        self.link("a", "b")
        self.link("b", os.path.join(self.home, ".ssh", "id_fake"))
        paths = [f["path"] for f in self.scan()["findings"] if f["id"] == "sensitive"]
        self.assertEqual(sorted(paths), ["a", "b"])


class TestHostile(Base):
    def test_control_chars_in_names_escaped(self):
        self.link("ev\x1b[31mil\nname", "missing\x07")
        res = self.scan()
        text = json.dumps(res)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertNotIn("\x1b", sc.render_text(res, res["findings"]))

    def test_bad_utf8_name(self):
        try:
            os.symlink("missing", os.path.join(os.fsencode(self.root), b"bad\xff\xfename"))
        except OSError:
            self.skipTest("filesystem rejects non-UTF-8 names")
        res = self.scan()
        self.assertEqual(self.ids(res), ["dangling"])
        json.dumps(res)

    def test_never_follows_into_outside(self):
        self.link("d", self.outside)
        os.symlink(self.outside, os.path.join(self.outside, "inner"))
        res = self.scan()
        self.assertEqual(res["scanned"], 1)

    def test_does_not_read_or_modify_targets(self):
        t = os.path.join(self.outside, "secret.txt")
        before = (os.stat(t).st_mtime, os.stat(t).st_atime)
        self.link("x", t)
        self.scan()
        self.assertEqual((os.stat(t).st_mtime, os.stat(t).st_atime), before)

    def test_max_entries_truncates(self):
        for i in range(30):
            open(os.path.join(self.root, "f%d" % i), "w").close()
        res = self.scan(max_entries=10)
        self.assertTrue(res["truncated"])

    def test_max_depth_truncates(self):
        os.makedirs(os.path.join(self.root, "a", "b", "c"))
        self.link("a/b/c/x", "missing")
        res = self.scan(max_depth=1)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["findings"], [])

    def test_deep_tree_default_ok(self):
        d = self.root
        for i in range(20):
            d = os.path.join(d, "d")
        os.makedirs(d)
        os.symlink("missing", os.path.join(d, "x"))
        self.assertEqual(self.ids(), ["dangling"])

    def test_unreadable_dir_counted(self):
        d = os.path.join(self.root, "locked")
        os.makedirs(d)
        os.chmod(d, 0)
        self.addCleanup(os.chmod, d, 0o755)
        res = self.scan()
        if os.geteuid() != 0:
            self.assertEqual(res["errors"], 1)

    def test_root_symlink_resolved(self):
        l = os.path.join(os.path.dirname(self.root), "rootlink")
        os.symlink(self.root, l)
        os.symlink("missing", os.path.join(self.root, "x"))
        res = sc.scan(l, home=self.home)
        self.assertEqual([f["id"] for f in res["findings"]], ["dangling"])
        self.assertEqual(res["root_resolved"], self.root)

    def test_fifo_and_special_files_ignored(self):
        os.mkfifo(os.path.join(self.root, "pipe"))
        self.assertEqual(self.scan()["findings"], [])


class TestCLI(Base):
    def test_clean_exit_0(self):
        code, out, _ = run_cli([self.root, "--home", self.home])
        self.assertEqual(code, 0)
        self.assertIn("clean", out)

    def test_findings_exit_1(self):
        self.link("x", "missing")
        code, _, _ = run_cli([self.root])
        self.assertEqual(code, 1)

    def test_fail_on_high_with_low_finding(self):
        self.link("x", "missing")
        code, _, _ = run_cli([self.root, "--fail-on", "high"])
        self.assertEqual(code, 0)

    def test_fail_on_medium_with_escape(self):
        self.link("x", self.outside)
        code, _, _ = run_cli([self.root, "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_fail_on_high_with_sensitive(self):
        self.link("x", os.path.join(self.home, ".ssh"))
        code, _, _ = run_cli([self.root, "--fail-on", "high", "--home", self.home])
        self.assertEqual(code, 1)

    def test_missing_dir_exit_2(self):
        code, _, err = run_cli([os.path.join(self.root, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_file_instead_of_dir_exit_2(self):
        f = os.path.join(self.root, "f")
        open(f, "w").close()
        code, _, _ = run_cli([f])
        self.assertEqual(code, 2)

    def test_no_args_exit_2(self):
        code, _, _ = run_cli([])
        self.assertEqual(code, 2)

    def test_bad_fail_on_exit_2(self):
        code, _, _ = run_cli([self.root, "--fail-on", "x"])
        self.assertEqual(code, 2)

    def test_bad_max_entries_exit_2(self):
        code, _, _ = run_cli([self.root, "--max-entries", "0"])
        self.assertEqual(code, 2)

    def test_json_valid(self):
        self.link("x", "missing")
        code, out, _ = run_cli([self.root, "--json"])
        data = json.loads(out)
        self.assertEqual(data["tool"], "symlinkcheck")
        self.assertEqual(data["findings"][0]["id"], "dangling")
        self.assertEqual(code, 1)

    def test_text_has_risk_fix(self):
        self.link("x", "missing")
        _, out, _ = run_cli([self.root])
        self.assertIn("risk:", out)
        self.assertIn("fix:", out)

    def test_findings_sorted_by_severity(self):
        self.link("a", "missing")
        self.link("b", os.path.join(self.home, ".ssh"))
        _, out, _ = run_cli([self.root, "--json", "--home", self.home])
        sev = [f["severity"] for f in json.loads(out)["findings"]]
        self.assertEqual(sev[0], "high")


if __name__ == "__main__":
    unittest.main()
