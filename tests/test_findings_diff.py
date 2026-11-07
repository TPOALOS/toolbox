import json
import unittest

from portlens import diff, findings


def cert(**kw):
    base = {"subject": {"CN": "host.test"}, "issuer": {"CN": "host.test"}, "not_before": "2024-01-01T00:00:00+00:00",
            "not_after": "2030-01-01T00:00:00+00:00", "days_left": 400, "expired": False, "not_yet_valid": False,
            "san": ["host.test"], "self_signed": False}
    base.update(kw)
    return base


def port(num, service="unknown", **kw):
    p = {"port": num, "state": "open", "service": service, "product": None, "version": None, "http": None, "tls": None}
    p.update(kw)
    return p


def host(addr, ports, hostname=None, up=True):
    return {"address": addr, "hostname": hostname, "up": up, "latency_ms": 1.0, "closed": 0, "filtered": 0, "ports": ports}


def rules(hosts, **kw):
    return {(f.rule, f.port) for f in findings.risk_findings(hosts, **kw)}


class RiskRuleTests(unittest.TestCase):
    def test_risky_services_on_network_hosts(self):
        h = host("192.168.1.5", [port(23, "telnet"), port(6379, "redis"), port(3306, "mysql"), port(445, "smb"), port(21, "ftp"),
                                 port(2375, "docker-api"), port(80, "http")])
        r = rules([h])
        for expected in (("telnet-exposed", 23), ("redis-exposed", 6379), ("database-exposed", 3306), ("smb-exposed", 445),
                         ("ftp-exposed", 21), ("docker-api-exposed", 2375)):
            self.assertIn(expected, r)
        self.assertFalse([x for x in r if x[1] == 80])

    def test_severities(self):
        f = {x.rule: x.severity for x in findings.risk_findings([host("10.0.0.1", [port(23, "telnet"), port(3306, "mysql"), port(5672, "amqp")])])}
        self.assertEqual(f, {"telnet-exposed": "HIGH", "database-exposed": "MEDIUM", "broker-exposed": "LOW"})

    def test_loopback_is_skipped_unless_requested(self):
        h = host("127.0.0.1", [port(6379, "redis")])
        self.assertEqual(rules([h]), set())
        self.assertEqual(rules([h], include_loopback=True), {("redis-exposed", 6379)})
        self.assertEqual(rules([host("::1", [port(6379, "redis")])]), set())

    def test_service_is_judged_by_what_was_found_not_the_port_number(self):
        self.assertEqual(rules([host("10.0.0.1", [port(8080, "redis")])]), {("redis-exposed", 8080)})
        self.assertEqual(rules([host("10.0.0.1", [port(6379, "http")])]), set())

    def test_closed_or_filtered_entries_are_ignored(self):
        self.assertEqual(rules([host("10.0.0.1", [port(23, "telnet", state="closed")])]), set())

    def test_ssh_protocol_1(self):
        self.assertIn(("ssh-protocol-1", 22), rules([host("10.0.0.1", [port(22, "ssh", protocol="1.5")])]))
        self.assertEqual(rules([host("10.0.0.1", [port(22, "ssh", protocol="1.99")])]), set())
        self.assertEqual(rules([host("10.0.0.1", [port(22, "ssh", protocol="2.0")])]), set())

    def test_version_disclosure(self):
        http = {"status": 200, "server": "nginx/1.22.1", "powered_by": "PHP/8.2.1"}
        r = findings.risk_findings([host("10.0.0.1", [port(80, "http", http=http)])])
        self.assertEqual(len([f for f in r if f.rule == "version-disclosure"]), 2)
        quiet = {"status": 200, "server": "nginx", "powered_by": None}
        self.assertEqual(rules([host("10.0.0.1", [port(80, "http", http=quiet)])]), set())


class TlsRuleTests(unittest.TestCase):
    def tls_rules(self, c=None, version="TLSv1.3", hostname=None):
        p = port(443, "https", tls={"version": version, "cipher": "X", "cert": c})
        return {(f.rule, f.severity) for f in findings.tls_findings({"address": "10.0.0.1"}, p, hostname)}

    def test_clean(self):
        self.assertEqual(self.tls_rules(cert()), set())

    def test_legacy_versions(self):
        for v in ("TLSv1", "TLSv1.1", "SSLv3"):
            self.assertIn(("legacy-tls", "MEDIUM"), self.tls_rules(cert(), version=v))
        self.assertEqual(self.tls_rules(cert(), version="TLSv1.2"), set())

    def test_expiry_levels(self):
        self.assertIn(("cert-expired", "HIGH"), self.tls_rules(cert(expired=True, days_left=-5)))
        self.assertIn(("cert-expiring", "HIGH"), self.tls_rules(cert(days_left=10)))
        self.assertIn(("cert-expiring", "MEDIUM"), self.tls_rules(cert(days_left=20)))
        self.assertEqual(self.tls_rules(cert(days_left=45)), set())
        self.assertIn(("cert-not-yet-valid", "MEDIUM"), self.tls_rules(cert(not_yet_valid=True)))

    def test_self_signed_is_low(self):
        self.assertIn(("self-signed-cert", "LOW"), self.tls_rules(cert(self_signed=True)))

    def test_name_matching(self):
        self.assertEqual(self.tls_rules(cert(san=["host.test"]), hostname="host.test"), set())
        self.assertEqual(self.tls_rules(cert(san=["*.example.org"]), hostname="www.example.org"), set())
        self.assertIn(("cert-name-mismatch", "MEDIUM"), self.tls_rules(cert(san=["host.test"]), hostname="other.test"))
        self.assertIn(("cert-name-mismatch", "MEDIUM"), self.tls_rules(cert(san=["*.example.org"]), hostname="a.b.example.org"))
        self.assertIn(("cert-name-mismatch", "MEDIUM"), self.tls_rules(cert(san=["*.example.org"]), hostname="example.org"))
        self.assertEqual(self.tls_rules(cert(san=["WWW.Example.org"]), hostname="www.EXAMPLE.org."), set())
        self.assertEqual(self.tls_rules(cert(san=[], subject={"CN": "legacy.test"}), hostname="legacy.test"), set())
        self.assertEqual(self.tls_rules(cert(san=["host.test"]), hostname=None), set())

    def test_no_tls_or_no_cert(self):
        self.assertEqual(self.tls_rules(None), set())
        self.assertEqual(findings.tls_findings({"address": "x"}, port(80), None), [])


class PolicyTests(unittest.TestCase):
    POLICY = json.dumps({"rules": [{"targets": ["192.168.1.0/24"], "allow": [22, 80]}, {"targets": "192.168.1.10", "allow": [3306]},
                                   {"targets": ["nas.lan"], "allow": [445]}], "default_allow": [443], "deny": [23], "require": [22]})

    def evaluate(self, hosts, text=None):
        found = findings.policy_findings(hosts, findings.load_policy(text or self.POLICY))
        return {(f.address, f.rule, f.port) for f in found}

    def test_allowed_ports_are_quiet(self):
        h = host("192.168.1.20", [port(22), port(80), port(443)])
        self.assertEqual(self.evaluate([h]), set())

    def test_unexpected_open_port(self):
        self.assertEqual(self.evaluate([host("192.168.1.20", [port(22), port(8080)])]), {("192.168.1.20", "unexpected-open-port", 8080)})

    def test_rules_stack_for_specific_hosts(self):
        self.assertEqual(self.evaluate([host("192.168.1.10", [port(22), port(3306)])]), set())
        self.assertEqual(self.evaluate([host("192.168.1.11", [port(22), port(3306)])]), {("192.168.1.11", "unexpected-open-port", 3306)})

    def test_deny_wins_over_allow(self):
        text = json.dumps({"rules": [{"targets": ["10.0.0.0/8"], "allow": [23, 22]}], "deny": [23]})
        r = self.evaluate([host("10.1.1.1", [port(22), port(23)])], text)
        self.assertEqual(r, {("10.1.1.1", "forbidden-port-open", 23)})

    def test_hostname_rule_and_default_allow(self):
        text = json.dumps({"rules": [{"targets": ["nas.lan"], "allow": [445]}], "default_allow": [443]})
        self.assertEqual(self.evaluate([host("10.9.9.9", [port(445), port(443)], hostname="NAS.lan")], text), set())
        r = self.evaluate([host("10.9.9.9", [port(445), port(443)], hostname="other.lan")], text)
        self.assertEqual(r, {("10.9.9.9", "unexpected-open-port", 445)})

    def test_required_ports(self):
        r = self.evaluate([host("192.168.1.20", [port(80)])])
        self.assertEqual(r, {("192.168.1.20", "required-port-closed", 22)})
        down = host("192.168.1.21", [], up=False)
        self.assertEqual(self.evaluate([down]), set())

    def test_ipv6_and_ipv4_do_not_cross_match(self):
        self.assertEqual(self.evaluate([host("fe80::1", [port(80)])]), {("fe80::1", "unexpected-open-port", 80), ("fe80::1", "required-port-closed", 22)})

    def test_validation_errors(self):
        for bad in ("not json", "[]", '{"allow": [1]}', '{"deny": "23"}', '{"deny": [0]}', '{"deny": [70000]}', '{"deny": [true]}',
                    '{"rules": [{"allow": [22]}]}', '{"rules": [{"targets": ["10.0.0.0/8"], "allow": ["22"]}]}'):
            with self.assertRaises(findings.PolicyError, msg=bad):
                findings.load_policy(bad)
        self.assertEqual(findings.load_policy("{}")["rules"], [])

    def test_sorting(self):
        f = [findings.Finding("LOW", "a", "10.0.0.2", 1, "t"), findings.Finding("HIGH", "b", "10.0.0.3", 1, "t"),
             findings.Finding("HIGH", "c", "10.0.0.1", 9, "t")]
        self.assertEqual([x.rule for x in findings.sort_findings(f)], ["c", "b", "a"])


def scan(hosts):
    return {"hosts": hosts}


class DiffTests(unittest.TestCase):
    def test_no_differences(self):
        s = scan([host("10.0.0.1", [port(22, "ssh")])])
        d = diff.diff_results(s, s)
        self.assertEqual(diff.render_diff(d), "No differences.")
        self.assertFalse(diff.has_exposure_growth(d))

    def test_opened_closed_changed(self):
        old = scan([host("10.0.0.1", [port(22, "ssh", product="OpenSSH", version="9.2"), port(80, "http")])])
        new = scan([host("10.0.0.1", [port(22, "ssh", product="OpenSSH", version="9.6"), port(3306, "mysql")])])
        d = diff.diff_results(old, new)
        c = d["changes"][0]
        self.assertEqual((c["opened"], c["closed"]), ([3306], [80]))
        self.assertEqual(c["changed"], [{"port": 22, "from": "ssh OpenSSH 9.2", "to": "ssh OpenSSH 9.6"}])
        self.assertTrue(diff.has_exposure_growth(d))
        text = diff.render_diff(d)
        for part in ("+ port 3306/tcp opened", "- port 80/tcp closed", "~ port 22/tcp: ssh OpenSSH 9.2 -> ssh OpenSSH 9.6"):
            self.assertIn(part, text)

    def test_closing_ports_is_not_growth(self):
        d = diff.diff_results(scan([host("10.0.0.1", [port(22), port(80)])]), scan([host("10.0.0.1", [port(22)])]))
        self.assertFalse(diff.has_exposure_growth(d))

    def test_new_and_gone_hosts(self):
        old = scan([host("10.0.0.1", [port(22)]), host("10.0.0.2", [port(22)])])
        new = scan([host("10.0.0.1", [port(22)]), host("10.0.0.3", [port(80), port(443)]), host("10.0.0.2", [], up=False)])
        d = diff.diff_results(old, new)
        self.assertEqual(d["gone_hosts"], ["10.0.0.2"])
        self.assertEqual(d["new_hosts"], [{"address": "10.0.0.3", "open_ports": [80, 443]}])
        self.assertTrue(diff.has_exposure_growth(d))
        self.assertIn("NEW HOST 10.0.0.3", diff.render_diff(d))

    def test_new_host_without_open_ports_is_not_growth(self):
        d = diff.diff_results(scan([]), scan([host("10.0.0.9", [])]))
        self.assertEqual(len(d["new_hosts"]), 1)
        self.assertFalse(diff.has_exposure_growth(d))

    def test_certificate_change(self):
        t1 = {"version": "TLSv1.3", "cert": cert(not_after="2030-01-01T00:00:00+00:00")}
        t2 = {"version": "TLSv1.3", "cert": cert(not_after="2031-01-01T00:00:00+00:00")}
        d = diff.diff_results(scan([host("10.0.0.1", [port(443, "https", tls=t1)])]), scan([host("10.0.0.1", [port(443, "https", tls=t2)])]))
        self.assertEqual(len(d["changes"][0]["certificates"]), 1)
        self.assertIn("certificate changed", diff.render_diff(d))


if __name__ == "__main__":
    unittest.main()
