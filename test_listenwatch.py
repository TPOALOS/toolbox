import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest

import listenwatch as lw

# Documentation-range addresses and made-up process names only.
SS = """tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      128             [::]:22            [::]:*    users:(("sshd",pid=812,fd=4))
tcp   LISTEN 0      511        127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=900,fd=5))
tcp   LISTEN 0      4096               *:6379             *:*    users:(("redis-server",pid=950,fd=6))
tcp   LISTEN 0      4096        192.0.2.7:8443       0.0.0.0:*    users:(("app",pid=1001,fd=7),("app",pid=1002,fd=7))
tcp   LISTEN 0      128            [::1]:631           [::]:*
tcp   ESTAB  0      0           192.0.2.7:22       198.51.100.9:50000
udp   UNCONN 0      0       127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=600,fd=13))
udp   UNCONN 0      0             0.0.0.0:5353       0.0.0.0:*
udp   UNCONN 0      0        192.0.2.7%eth0:68         0.0.0.0:*    users:(("dhclient",pid=500,fd=9))
"""

LSOF_TCP = """COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd  512 jane    4u  IPv4 0x1234567890abcdef      0t0  TCP *:49152 (LISTEN)
rapportd  512 jane    5u  IPv6 0x1234567890abcdee      0t0  TCP *:49152 (LISTEN)
ControlCe 530 jane    8u  IPv4 0x1234567890abcde1      0t0  TCP 127.0.0.1:7000 (LISTEN)
node     1200 jane   20u  IPv6 0x1234567890abcde2      0t0  TCP [::1]:3000 (LISTEN)
Google\\x20Chrome 777 jane  30u  IPv4 0x1234567890abcde3      0t0  TCP 192.0.2.20:8080 (LISTEN)
"""

LSOF_UDP = """COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
mDNSRespo 300 root    7u  IPv4 0x1234567890abcde4      0t0  UDP *:5353
mDNSRespo 300 root    8u  IPv6 0x1234567890abcde5      0t0  UDP *:5353
ntpd      310 root    9u  IPv4 0x1234567890abcde6      0t0  UDP *:*
"""


def completed(stdout="", code=0):
    return subprocess.CompletedProcess([], code, stdout, "")


class ParseHelperTests(unittest.TestCase):
    def test_split_hostport(self):
        cases = {"127.0.0.1:22": ("127.0.0.1", 22), "[::1]:631": ("::1", 631), "*:80": ("*", 80), "0.0.0.0:443": ("0.0.0.0", 443),
                 "127.0.0.53%lo:53": ("127.0.0.53", 53), "[fe80::1%lo0]:123": ("fe80::1", 123), ":::22": ("::", 22),
                 "fe80::1%lo0.123": ("fe80::1", 123)}
        for text, expected in cases.items():
            self.assertEqual(lw.split_hostport(text), expected, text)

    def test_unparseable(self):
        for text in ("*:*", "garbage", "host:abc", ""):
            self.assertIsNone(lw.split_hostport(text), text)

    def test_scope(self):
        expected = {"127.0.0.1": "local", "127.9.9.9": "local", "::1": "local", "localhost": "local", "0.0.0.0": "all",
                    "::": "all", "*": "all", "": "all", "192.0.2.7": "specific", "10.0.0.5": "specific", "fe80::1": "specific",
                    "my-host.example": "specific"}
        for host, scope in expected.items():
            self.assertEqual(lw.classify_scope(host), scope, host)


class SsParseTests(unittest.TestCase):
    def setUp(self):
        self.records = lw.dedupe(lw.parse_ss(SS))

    def by_port(self, port, proto="tcp"):
        return [r for r in self.records if r["port"] == port and r["proto"] == proto]

    def test_counts_and_filtering(self):
        # ESTAB lines are ignored; the :22 pair (IPv4 + IPv6) stays as two distinct addresses
        self.assertEqual(len(self.records), 9)
        self.assertEqual({r["proto"] for r in self.records}, {"tcp", "udp"})

    def test_ssh_wildcards(self):
        self.assertEqual(sorted(r["address"] for r in self.by_port(22)), ["0.0.0.0", "::"])
        self.assertTrue(all(r["scope"] == "all" and r["process"] == "sshd" and r["pid"] == 812 for r in self.by_port(22)))

    def test_loopback_and_specific(self):
        self.assertEqual(self.by_port(5432)[0]["scope"], "local")
        self.assertEqual(self.by_port(631)[0]["scope"], "local")
        self.assertEqual(self.by_port(8443)[0]["scope"], "specific")
        self.assertEqual(self.by_port(8443)[0]["pid"], 1001)   # first of the shared sockets

    def test_star_address(self):
        r = self.by_port(6379)[0]
        self.assertEqual((r["scope"], r["service"], r["process"]), ("all", "redis", "redis-server"))

    def test_udp_and_zone_ids(self):
        self.assertEqual(self.by_port(53, "udp")[0]["address"], "127.0.0.53")
        self.assertEqual(self.by_port(68, "udp")[0]["address"], "192.0.2.7")
        self.assertIsNone(self.by_port(5353, "udp")[0]["process"])

    def test_junk_is_ignored(self):
        self.assertEqual(lw.parse_ss("\nnot a socket line\ntcp LISTEN\n"), [])


class LsofParseTests(unittest.TestCase):
    def test_tcp(self):
        records = lw.dedupe(lw.parse_lsof(LSOF_TCP))
        self.assertEqual([(r["port"], r["scope"]) for r in records], [(3000, "local"), (7000, "local"), (8080, "specific"),
                                                                    (49152, "all")])  # IPv4 and IPv6 wildcard collapse to one
        chrome = [r for r in records if r["port"] == 8080][0]
        self.assertEqual((chrome["process"], chrome["pid"]), ("Google Chrome", 777))

    def test_udp_skips_unbound_entries(self):
        records = lw.parse_lsof(LSOF_UDP)
        self.assertEqual([r["port"] for r in records], [5353, 5353])
        self.assertEqual(records[0]["proto"], "udp")

    def test_connected_udp_flows_are_not_listeners(self):
        flow = "Chrome 777 jane 30u IPv4 0x1 0t0 UDP 192.0.2.20:57858->198.51.100.10:443\n"
        self.assertEqual(lw.parse_lsof(flow), [])

    def test_header_and_junk(self):
        self.assertEqual(lw.parse_lsof("COMMAND PID USER\nnothing here\n"), [])


class AssessTests(unittest.TestCase):
    def assessed(self, **kw):
        return {(r["port"], r["proto"], r["address"]): r for r in lw.assess(lw.dedupe(lw.parse_ss(SS)), **kw)}

    def test_default_severities(self):
        a = self.assessed()
        self.assertEqual(a[(22, "tcp", "0.0.0.0")]["severity"], "MEDIUM")
        self.assertEqual(a[(6379, "tcp", "*")]["severity"], "HIGH")
        self.assertIn("redis should not face the network", a[(6379, "tcp", "*")]["reason"])
        self.assertEqual(a[(5432, "tcp", "127.0.0.1")]["severity"], "OK")
        self.assertEqual(a[(8443, "tcp", "192.0.2.7")]["severity"], "MEDIUM")
        self.assertIn("192.0.2.7", a[(8443, "tcp", "192.0.2.7")]["reason"])

    def test_allow_list(self):
        a = self.assessed(allow_ports={22, 8443})
        self.assertEqual(a[(22, "tcp", "0.0.0.0")]["severity"], "OK")
        self.assertIn("allow list", a[(22, "tcp", "0.0.0.0")]["reason"])
        self.assertEqual(a[(6379, "tcp", "*")]["severity"], "HIGH")

    def test_allowing_a_risky_port_is_respected(self):
        self.assertEqual(self.assessed(allow_ports={6379})[(6379, "tcp", "*")]["severity"], "OK")

    def test_baseline_suppresses_known_and_flags_new(self):
        baseline = ["tcp/22/all", "udp/5353/all", "udp/68/specific"]
        a = self.assessed(baseline=baseline)
        self.assertEqual(a[(22, "tcp", "0.0.0.0")]["severity"], "OK")
        self.assertIn("in your baseline", a[(22, "tcp", "0.0.0.0")]["reason"])
        self.assertEqual(a[(6379, "tcp", "*")]["severity"], "HIGH")
        self.assertIn("NEW since the baseline", a[(6379, "tcp", "*")]["reason"])

    def test_removed_since_baseline(self):
        records = lw.dedupe(lw.parse_ss(SS))
        self.assertEqual(lw.removed_since(records, ["tcp/22/all", "tcp/9999/all"]), ["tcp/9999/all"])

    def test_local_only_is_never_a_finding(self):
        recs = lw.assess([lw.make_record("tcp", "127.0.0.1", 5432, "postgres", 1)])
        self.assertEqual(recs[0]["severity"], "OK")


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._t.name, "base.json")

    def tearDown(self):
        self._t.cleanup()

    def test_roundtrip_only_network_listeners(self):
        lw.save_baseline(self.path, lw.dedupe(lw.parse_ss(SS)))
        keys = lw.load_baseline(self.path)
        self.assertIn("tcp/22/all", keys)
        self.assertIn("tcp/6379/all", keys)
        self.assertNotIn("tcp/5432/local", keys)
        self.assertEqual(keys, sorted(set(keys)))
        self.assertFalse(os.path.exists(self.path + ".tmp"))

    def test_baseline_has_no_process_names_or_pids(self):
        lw.save_baseline(self.path, lw.dedupe(lw.parse_ss(SS)))
        with open(self.path) as fh:
            text = fh.read()
        self.assertNotIn("sshd", text)
        self.assertNotIn("812", text)

    def test_bad_baselines(self):
        for content in ('{"listeners": [1, 2]}', '"text"', "not json", '{"listeners": "x"}'):
            with open(self.path, "w") as fh:
                fh.write(content)
            with self.assertRaises(ValueError):
                lw.load_baseline(self.path)

    def test_plain_list_is_accepted(self):
        with open(self.path, "w") as fh:
            fh.write('["tcp/22/all"]')
        self.assertEqual(lw.load_baseline(self.path), ["tcp/22/all"])


class CollectTests(unittest.TestCase):
    def test_prefers_ss(self):
        calls = []

        def runner(argv):
            calls.append(argv[0])
            return completed(SS)
        records, tool = lw.collect(runner, which=lambda n: "/usr/bin/" + n)
        self.assertEqual((tool, calls), ("ss", ["ss"]))
        self.assertTrue(records)

    def test_lsof_fallback_runs_both_commands(self):
        seen = []

        def runner(argv):
            seen.append(argv)
            return completed(LSOF_TCP if "-iTCP" in argv else LSOF_UDP)
        records, tool = lw.collect(runner, which=lambda n: "/usr/sbin/lsof" if n == "lsof" else None)
        self.assertEqual(tool, "lsof")
        self.assertEqual(len(seen), 2)
        self.assertTrue({"tcp", "udp"} <= {r["proto"] for r in records})

    def test_lsof_exit_one_means_nothing_found(self):
        records, tool = lw.collect(lambda argv: completed("", 1), which=lambda n: "/x" if n == "lsof" else None)
        self.assertEqual((records, tool), ([], "lsof"))

    def test_ss_failure_falls_back_to_lsof(self):
        def runner(argv):
            return completed("", 1) if argv[0] == "ss" else completed(LSOF_TCP if "-iTCP" in argv else "")
        records, tool = lw.collect(runner, which=lambda n: "/x")
        self.assertEqual(tool, "lsof")

    def test_no_tool_available(self):
        with self.assertRaises(RuntimeError):
            lw.collect(lambda argv: completed(), which=lambda n: None)

    def test_commands_are_fixed_argument_lists_without_a_shell(self):
        seen = []
        lw.collect(lambda argv: seen.append(argv) or completed(SS), which=lambda n: "/x")
        self.assertEqual(seen, [["ss", "-H", "-tuln", "-p"]])

    def test_real_machine_does_not_crash(self):
        try:
            records, tool = lw.collect()
        except RuntimeError:
            self.skipTest("no ss or lsof here")
        self.assertIn(tool, ("ss", "lsof"))
        for r in records:
            self.assertIn(r["scope"], ("local", "all", "specific"))
            self.assertTrue(0 < r["port"] < 65536)


def run_main(*argv, ss_output=SS):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = lw.main(list(argv), runner=lambda a: completed(ss_output), which=lambda n: "/x" if n == "ss" else None)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_findings_exit_one_and_hide_local_by_default(self):
        code, out, err = run_main()
        self.assertEqual(code, 1)
        self.assertIn("HIGH", out)
        self.assertIn("redis", out)
        self.assertNotIn("postgres", out)       # loopback only
        self.assertIn("finding(s) (via ss)", err)

    def test_sorted_by_severity(self):
        _, out, _ = run_main()
        severities = [l.split()[0] for l in out.splitlines() if l[:1] in "HMO" and l.split()[0] in ("HIGH", "MEDIUM", "OK")]
        self.assertEqual(severities, sorted(severities, key={"HIGH": 0, "MEDIUM": 1, "OK": 2}.get))

    def test_all_flag_shows_local_listeners(self):
        _, out, _ = run_main("--all")
        self.assertIn("postgres", out)

    def test_allow_everything_exits_zero(self):
        code, _, _ = run_main("--allow", "22,6379,8443,5353,68")
        self.assertEqual(code, 0)

    def test_json(self):
        code, out, _ = run_main("--json", "--allow", "22")
        data = json.loads(out)
        self.assertEqual((code, data["tool"]), (1, "ss"))
        self.assertTrue(all(l["scope"] != "local" for l in data["listeners"]))
        self.assertEqual(data["findings"], 4)  # redis, 8443, mDNS udp, dhcp udp (22 is allowed)

    def test_write_baseline_then_compare(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.json")
            code, _, err = run_main("--write-baseline", path)
            self.assertEqual(code, 0)
            self.assertIn("written", err)
            self.assertEqual(run_main("--baseline", path)[0], 0)
            changed = SS + 'tcp   LISTEN 0      128          0.0.0.0:27017      0.0.0.0:*    users:(("mongod",pid=77,fd=3))\n'
            code, out, _ = run_main("--baseline", path, ss_output=changed)
            self.assertEqual(code, 1)
            self.assertIn("mongodb", out)
            self.assertIn("NEW since the baseline", out)
            fewer = "\n".join(l for l in SS.splitlines() if ":6379" not in l)
            code, out, _ = run_main("--baseline", path, ss_output=fewer)
            self.assertEqual(code, 0)
            self.assertIn("GONE   tcp/6379/all", out)

    def test_tcp_only(self):
        _, out, _ = run_main("--tcp-only", "--json")
        self.assertEqual({l["proto"] for l in json.loads(out)["listeners"]}, {"tcp"})
        self.assertEqual(run_main("--tcp-only", "--allow", "22,6379,8443")[0], 0)

    def test_bad_arguments(self):
        self.assertEqual(run_main("--allow", "22,abc")[0], 2)
        self.assertEqual(run_main("--allow", "70000")[0], 2)
        self.assertEqual(run_main("--baseline", "/nonexistent/baseline.json")[0], 2)

    def test_no_tool_is_exit_two(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lw.main([], runner=lambda a: completed(), which=lambda n: None)
        self.assertEqual(code, 2)
        self.assertIn("could not list sockets", err.getvalue())

    def test_empty_machine(self):
        code, out, err = run_main(ss_output="")
        self.assertEqual((code, out), (0, ""))
        self.assertIn("0 network-reachable", err)

    def test_command_timeout_is_reported_not_raised(self):
        def runner(argv):
            raise subprocess.TimeoutExpired(argv, 10)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lw.main([], runner=runner, which=lambda n: "/x")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
