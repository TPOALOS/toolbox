import contextlib
import io
import json
import os
import tempfile
import unittest

import systemd_audit as sa

HERE = os.path.dirname(os.path.abspath(__file__))


def unit(body, name="x.service"):
    entries, _bad = sa.parse("[Service]\n" + body, name)
    return sa.Unit(name, entries)


def rules(body):
    return {f["rule"]: f for f in sa.audit(unit(body))[0]}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def write(self, name, text):
        p = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sa.main(list(argv), out=out)
        return code, out.getvalue(), err.getvalue()


class ParseTests(unittest.TestCase):
    def test_comments_sections_and_continuations(self):
        entries, bad = sa.parse("# c\n; c2\n[Unit]\nDescription=a=b\n[Service]\nExecStart=/bin/x \\\n  --one \\\n  --two\nUser=app\n", "f")
        got = [(s, k, v) for s, k, v, _p, _l in entries]
        self.assertEqual(got, [("Unit", "Description", "a=b"), ("Service", "ExecStart", "/bin/x --one --two"), ("Service", "User", "app")])
        self.assertEqual(bad, [])

    def test_comment_inside_a_continuation_is_ignored(self):
        entries, _ = sa.parse("[Service]\nExecStart=/bin/x \\\n# a comment\n --flag\nUser=app\n", "f")
        self.assertEqual([(k, v) for _s, k, v, _p, _l in entries], [("ExecStart", "/bin/x --flag"), ("User", "app")])

    def test_bad_lines_are_reported(self):
        _e, bad = sa.parse("orphan=1\n[Service]\nnonsense\n", "f")
        self.assertEqual([(l, t) for _p, l, t in bad], [(1, "orphan=1"), (3, "nonsense")])

    def test_empty_assignment_resets_a_list(self):
        u = unit("ExecStart=/tmp/a\nExecStart=\nExecStart=/usr/bin/b\n")
        self.assertEqual([v for v, _p, _l in u.values["ExecStart"]], ["/usr/bin/b"])


class RuleTests(unittest.TestCase):
    def test_root_detection(self):
        self.assertEqual(rules("ExecStart=/usr/bin/x\n")["SD001"]["severity"], "high")
        self.assertEqual(rules("ExecStart=/usr/bin/x\nNoNewPrivileges=yes\n")["SD001"]["severity"], "medium")
        self.assertIn("SD001", rules("User=root\n"))
        self.assertIn("SD001", rules("User=0\n"))
        self.assertNotIn("SD001", rules("User=app\n"))

    def test_dynamic_user_implies_its_documented_settings(self):
        r = rules("DynamicUser=yes\n")
        for rid in ("SD001", "SD002", "SD003", "SD004", "SD005", "SD011"):
            self.assertNotIn(rid, r, rid)
        self.assertIn("SD006", r)                       # PrivateDevices is not implied

    def test_protect_system_levels(self):
        self.assertNotIn("SD003", rules("User=a\nProtectSystem=strict\n"))
        self.assertNotIn("SD003", rules("User=a\nProtectSystem=full\n"))
        self.assertIn("SD003", rules("User=a\nProtectSystem=yes\n"))

    def test_protect_home_values(self):
        for v in ("yes", "read-only", "tmpfs"):
            self.assertNotIn("SD004", rules("ProtectHome=%s\n" % v), v)
        self.assertIn("SD004", rules("ProtectHome=no\n"))

    def test_capability_bounding_set(self):
        self.assertEqual(rules("User=a\n")["SD007"]["severity"], "low")
        self.assertEqual(rules("ExecStart=/x\n")["SD007"]["severity"], "medium")
        self.assertNotIn("SD007", rules("CapabilityBoundingSet=\n"))
        self.assertNotIn("SD007", rules("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"))
        self.assertIn("SD007", rules("CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_RAW\n"))
        self.assertNotIn("SD007", rules("CapabilityBoundingSet=~CAP_SYS_ADMIN\n"))

    def test_exec_from_world_writable_directory(self):
        for key in sa.EXEC_KEYS:
            self.assertIn("SD020", rules("%s=/tmp/run.sh\n" % key), key)
        self.assertIn("SD020", rules("ExecStart=-/var/tmp/x\n"))
        self.assertNotIn("SD020", rules("ExecStart=/usr/bin/x /tmp/data\n"))     # an argument, not the program

    def test_home_program_only_matters_for_root(self):
        self.assertIn("SD021", rules("ExecStart=/home/bob/app\n"))
        self.assertNotIn("SD021", rules("User=bob\nExecStart=/home/bob/app\n"))

    def test_privileged_prefixes(self):
        self.assertEqual(rules("User=a\nExecStartPre=+/usr/bin/x\n")["SD022"]["severity"], "medium")
        self.assertEqual(rules("User=a\nExecStartPre=!/usr/bin/x\n")["SD022"]["severity"], "low")
        self.assertNotIn("SD022", rules("User=a\nExecStart=-/usr/bin/x\n"))

    def test_secrets_in_environment_never_show_the_value(self):
        secret = "hunter2" + "hunter2"
        f = rules('Environment="DB_PASSWORD=%s" MODE=prod\n' % secret)["SD023"]
        self.assertIn("DB_PASSWORD", f["message"])
        self.assertNotIn(secret, json.dumps(f))

    def test_environment_false_positives(self):
        for v in ("TOKEN_FILE=/run/secrets/t", "API_KEY_PATH=/etc/k", "PASSWORD=${DB_PASSWORD}", "SECRET=changeme",
                  "TOKEN=", "SECRET=/run/credentials/x", "MODE=production", "PASSWORD=<set-me>"):
            self.assertNotIn("SD023", rules("Environment=%s\n" % v), v)

    def test_environment_file_in_tmp(self):
        self.assertIn("SD025", rules("EnvironmentFile=-/tmp/env\n"))
        self.assertNotIn("SD025", rules("EnvironmentFile=/etc/app.env\n"))

    def test_ambient_capabilities(self):
        self.assertIn("SD024", rules("User=a\nAmbientCapabilities=CAP_SYS_ADMIN\n"))
        self.assertNotIn("SD024", rules("User=a\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"))

    def test_score_bounds(self):
        self.assertEqual(sa.audit(unit("ExecStart=/usr/bin/x\n"))[1], 0)
        with open(os.path.join(HERE, "examples", "hardened.service")) as fh:
            entries, _ = sa.parse(fh.read(), "h")
        found, score = sa.audit(sa.Unit("h", entries))
        self.assertEqual((found, score), ([], 100))
        self.assertEqual([sa.grade(x) for x in (100, 85, 70, 50, 30, 0)], ["A", "A", "B", "C", "D", "F"])


class DropInTests(Base):
    def test_drop_ins_are_applied_in_order(self):
        p = self.write("app.service", "[Service]\nExecStart=/usr/bin/app\n")
        self.write("app.service.d/20-user.conf", "[Service]\nUser=app\n")
        self.write("app.service.d/10-root.conf", "[Service]\nUser=root\n")
        self.write("app.service.d/ignored.txt", "[Service]\nUser=root\n")
        u, _ = sa.load_unit(p)
        self.assertEqual(u.last("User"), "app")

    def test_drop_in_can_weaken_a_unit_and_is_named(self):
        p = self.write("app.service", "[Service]\nDynamicUser=yes\nExecStart=/usr/bin/app\n")
        self.write("app.service.d/override.conf", "[Service]\nExecStart=\nExecStart=/tmp/app\n")
        u, _ = sa.load_unit(p)
        f = {x["rule"]: x for x in sa.audit(u)[0]}["SD020"]
        self.assertTrue(f["file"].endswith("override.conf"))

    def test_type_wide_and_template_drop_ins(self):
        p = self.write("web@1.service", "[Service]\nExecStart=/usr/bin/web\n")
        self.write("service.d/all.conf", "[Service]\nNoNewPrivileges=yes\n")
        self.write("web@.service.d/user.conf", "[Service]\nUser=web\n")
        u, _ = sa.load_unit(p)
        self.assertTrue(u.yes("NoNewPrivileges"))
        self.assertEqual(u.last("User"), "web")


class CliTests(Base):
    def test_exit_codes_and_fail_on(self):
        weak = self.write("weak.service", "[Service]\nExecStart=/usr/bin/x\n")
        self.assertEqual(self.run_cli(weak)[0], 1)
        self.assertEqual(self.run_cli(weak, "--fail-on", "never")[0], 0)
        mid = self.write("mid.service", "[Service]\nUser=app\nExecStart=/usr/bin/x\n")
        self.assertEqual(self.run_cli(mid)[0], 0)
        self.assertEqual(self.run_cli(mid, "--fail-on", "medium")[0], 1)

    def test_ignore_min_severity_and_json(self):
        weak = self.write("weak.service", "[Service]\nExecStart=/usr/bin/x\n")
        self.assertEqual(self.run_cli(weak, "--ignore", "SD001")[0], 0)
        _c, out, _e = self.run_cli(weak, "--min-severity", "high")
        self.assertIn("SD001", out)
        self.assertNotIn("SD005", out)
        _c, out, _e = self.run_cli(weak, "--json")
        data = json.loads(out)
        self.assertEqual(data["units"][0]["unit"], "weak.service")
        self.assertEqual(data["units"][0]["grade"], "F")

    def test_directory_masked_and_non_service_files(self):
        self.write("a.service", "[Service]\nDynamicUser=yes\nExecStart=/usr/bin/a\n")
        self.write("empty.service", "")
        self.write("notes.txt", "hello")
        self.write("only-unit.service", "[Unit]\nDescription=x\n")
        code, out, _ = self.run_cli(self.tmp)
        self.assertEqual(code, 0)
        self.assertIn("a.service  score", out)
        self.assertIn("empty.service  skipped: masked or empty", out)
        self.assertIn("only-unit.service  skipped: no [Service] section", out)
        self.assertNotIn("notes.txt", out)

    def test_input_errors(self):
        self.assertEqual(self.run_cli(os.path.join(self.tmp, "nope.service"))[0], 2)
        self.assertEqual(self.run_cli(self.tmp)[0], 2)                         # no services in the folder
        self.assertEqual(self.run_cli(self.tmp, "--ignore", "SD999")[0], 2)
        big = self.write("big.service", "[Service]\n" + "#" * (sa.MAX_SIZE + 10))
        self.assertEqual(self.run_cli(big)[0], 2)

    def test_non_utf8_and_junk_do_not_crash(self):
        p = os.path.join(self.tmp, "junk.service")
        with open(p, "wb") as fh:
            fh.write(b"[Service]\nExecStart=\xff\xfe\x00/bin/x \"unbalanced\n\\\n=\n[")
        self.assertIn(self.run_cli(p)[0], (0, 1))

    def test_list_rules_and_readme_documents_every_rule(self):
        _c, out, _ = self.run_cli("--list-rules")
        with open(os.path.join(HERE, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        for rid in sa.RULES:
            self.assertIn(rid, out)
            self.assertIn(rid, readme)


if __name__ == "__main__":
    unittest.main()
