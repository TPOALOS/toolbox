import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from portlens import cli, findings, scanner

from . import servers

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fake_result(address, ports=()):
    r = scanner.HostResult(address)
    r.up = True
    r.ports = [{"port": p, "state": "open", "service": "unknown"} for p in ports]
    return r


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, text):
        with open(self.path(name), "w") as fh:
            fh.write(text)
        return self.path(name)

    def run_cli(self, *argv):
        out = io.StringIO()
        with mock.patch("sys.stderr", io.StringIO()) as err:
            code = cli.main(list(argv), out=out)
        return code, out.getvalue(), err.getvalue()


class LocalScanTests(Base):
    def setUp(self):
        super().setUp()
        self.ssh = servers.banner_server(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")
        self.addCleanup(self.ssh.close)
        self.fast = ["--timeout", "0.5", "--retries", "0", "-q"]

    def test_text_output(self):
        code, out, _ = self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), *self.fast)
        self.assertEqual(code, 0)
        for part in ("host is up", "%d/tcp" % self.ssh.port, "ssh", "OpenSSH 9.2p1", "Findings (0)"):
            self.assertIn(part, out)

    def test_json_csv_and_save_then_diff(self):
        saved = self.path("a.json")
        code, out, _ = self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--format", "json", "--save", saved, *self.fast)
        data = json.loads(out)
        self.assertEqual(data["hosts"][0]["ports"][0]["service"], "ssh")
        with open(saved) as fh:
            self.assertEqual(json.load(fh)["hosts"][0]["address"], "127.0.0.1")
        code, out, _ = self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--format", "csv", *self.fast)
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0][:4], ["address", "hostname", "port", "state"])
        self.assertEqual((rows[1][0], rows[1][2], rows[1][4]), ("127.0.0.1", str(self.ssh.port), "ssh"))
        # same scan twice -> no drift
        b = self.path("b.json")
        self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--save", b, *self.fast)
        code, out, _ = self.run_cli("diff", saved, b)
        self.assertEqual((code, out.strip()), (0, "No differences."))

    def test_diff_detects_new_port_and_exit_code(self):
        extra = servers.banner_server(b"+OK pop ready\r\n")
        self.addCleanup(extra.close)
        a, b = self.path("a.json"), self.path("b.json")
        self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--save", a, *self.fast)
        self.run_cli("scan", "127.0.0.1", "-p", "%d,%d" % (self.ssh.port, extra.port), "--save", b, *self.fast)
        code, out, _ = self.run_cli("diff", a, b)
        self.assertEqual(code, 1)
        self.assertIn("port %d/tcp opened" % extra.port, out)
        code, out, _ = self.run_cli("diff", a, b, "--format", "json")
        self.assertEqual(json.loads(out)["changes"][0]["opened"], [extra.port])
        self.assertEqual(self.run_cli("diff", b, a)[0], 0)      # closing a port is not growth

    def test_policy_violation_exit_code(self):
        policy = self.write("p.json", json.dumps({"rules": [{"targets": ["127.0.0.0/8"], "allow": [22]}]}))
        code, out, _ = self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--policy", policy, *self.fast)
        self.assertEqual(code, 1)
        self.assertIn("unexpected-open-port", out)
        ok = self.write("ok.json", json.dumps({"rules": [{"targets": ["127.0.0.0/8"], "allow": [self.ssh.port]}]}))
        self.assertEqual(self.run_cli("scan", "127.0.0.1", "-p", str(self.ssh.port), "--policy", ok, *self.fast)[0], 0)

    def test_risk_rules_skip_loopback_unless_asked(self):
        redis = servers.banner_server(b"-NOAUTH Authentication required.\r\n")
        self.addCleanup(redis.close)
        args = ("scan", "127.0.0.1", "-p", str(redis.port), *self.fast)
        self.assertEqual(self.run_cli(*args)[0], 0)
        code, out, _ = self.run_cli(*args, "--risk-loopback")
        self.assertEqual(code, 1)
        self.assertIn("redis-exposed", out)
        self.assertEqual(self.run_cli(*args, "--risk-loopback", "--no-risk-rules")[0], 0)

    def test_target_file_and_options(self):
        tf = self.write("t.txt", "# my hosts\n127.0.0.1   # laptop\n\n")
        code, out, _ = self.run_cli("scan", "-iL", tf, "-p", str(self.ssh.port), "--no-probes", *self.fast)
        self.assertEqual(code, 0)
        self.assertIn("127.0.0.1", out)

    def test_top_ports_option(self):
        code, out, _ = self.run_cli("scan", "127.0.0.1", "--top", "5", "--timeout", "0.3", "--retries", "0", "-q", "--format", "json")
        self.assertEqual(json.loads(out)["meta"]["ports"], 5)


class ScopeGuardTests(Base):
    def run_public(self, *extra, targets=("8.8.8.8",)):
        with mock.patch.object(scanner, "scan", side_effect=lambda t, p, o=None, **kw: [fake_result(x.address) for x in t]) as m:
            code, out, err = self.run_cli("scan", *targets, "-p", "53", "-q", *extra)
        return code, out, err, m

    def test_public_targets_are_refused_by_default(self):
        code, out, err, m = self.run_public()
        self.assertEqual(code, 2)
        self.assertIn("refusing to scan", err)
        self.assertIn("--allow-public and --i-am-authorized", err)
        m.assert_not_called()

    def test_one_flag_is_not_enough(self):
        for flags in (("--allow-public",), ("--i-am-authorized",)):
            code, _, err, m = self.run_public(*flags)
            self.assertEqual(code, 2, flags)
            m.assert_not_called()

    def test_both_flags_allow_and_warn(self):
        code, out, err, m = self.run_public("--allow-public", "--i-am-authorized")
        self.assertEqual(code, 0)
        self.assertIn("you confirmed you are authorized", err)
        m.assert_called_once()

    def test_mixed_private_and_public_is_refused(self):
        code, _, err, m = self.run_public(targets=("192.168.1.5", "8.8.4.4"))
        self.assertEqual(code, 2)
        self.assertIn("8.8.4.4", err)
        m.assert_not_called()

    def test_public_scans_are_capped(self):
        code, _, err, m = self.run_public("--allow-public", "--i-am-authorized", "--max-hosts", "5000", targets=("203.0.113.0/24", "198.51.100.0/24"))
        self.assertEqual(code, 2)
        self.assertIn("limited to 256", err)
        m.assert_not_called()

    def test_hostname_resolving_to_public_is_refused(self):
        resolver = lambda host, _p, proto=0: [(2, 1, 6, "", ("8.8.8.8", 0))]
        with mock.patch("socket.getaddrinfo", resolver), mock.patch.object(scanner, "scan") as m:
            code, _, err = self.run_cli("scan", "sneaky.internal.example", "-p", "53", "-q")
        self.assertEqual(code, 2)
        self.assertIn("refusing to scan", err)
        self.assertIn("8.8.8.8", err)
        m.assert_not_called()

    def test_private_ranges_need_no_flags(self):
        with mock.patch.object(scanner, "scan", side_effect=lambda t, p, o=None, **kw: [fake_result(x.address) for x in t]) as m:
            code, *_ = self.run_cli("scan", "10.0.0.0/30", "192.168.5.9", "-p", "22", "-q")
        self.assertEqual(code, 0)
        m.assert_called_once()


class ErrorTests(Base):
    def test_usage_errors_exit_2(self):
        cases = [("scan",), ("scan", "127.0.0.1", "-p", "99999"), ("scan", "127.0.0.1", "-p", "22", "--top", "5"),
                 ("scan", "127.0.0.1", "--rate", "999999"), ("scan", "127.0.0.1", "--concurrency", "0"),
                 ("scan", "127.0.0.1", "--timeout", "0"), ("scan", "10.0.0.0/8"), ("scan", "-iL", "/nonexistent/targets.txt"),
                 ("scan", "127.0.0.1", "--policy", "/nonexistent/policy.json")]
        for argv in cases:
            code, _, err = self.run_cli(*argv, "-q")[0:3]
            self.assertEqual(code, 2, argv)
            self.assertIn("portlens: error", err, argv)

    def test_bad_policy_file(self):
        bad = self.write("bad.json", '{"deny": ["x"]}')
        self.assertEqual(self.run_cli("scan", "127.0.0.1", "-p", "22", "--policy", bad, "-q")[0], 2)

    def test_diff_rejects_non_scan_files(self):
        junk = self.write("junk.json", '{"hello": 1}')
        broken = self.write("broken.json", "{not json")
        self.assertEqual(self.run_cli("diff", junk, junk)[0], 2)
        self.assertEqual(self.run_cli("diff", broken, broken)[0], 2)
        self.assertEqual(self.run_cli("diff", self.path("missing.json"), junk)[0], 2)


class HelperCommandTests(Base):
    def test_ports_listing(self):
        code, out, _ = self.run_cli("ports", "--top", "5")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[0].split(), ["80", "http"])
        self.assertEqual(len(out.splitlines()), 5)

    def test_policy_example_is_valid(self):
        code, out, _ = self.run_cli("policy-example")
        self.assertEqual(code, 0)
        policy = findings.load_policy(out)
        self.assertTrue(policy["deny"] and policy["rules"])

    def test_module_entry_point(self):
        r = subprocess.run([sys.executable, "-m", "portlens", "--version"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("1.0.0", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
