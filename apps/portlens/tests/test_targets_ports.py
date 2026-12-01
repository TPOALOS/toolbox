import socket
import unittest

from portlens import ports, targets


def fake_resolver(mapping):
    def resolve(host, _port, proto=0):
        if host not in mapping:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in mapping[host]]
    return resolve


class TargetTests(unittest.TestCase):
    def addrs(self, spec, **kw):
        return [t.address for t in targets.expand(spec, **kw)]

    def test_single_addresses(self):
        self.assertEqual(self.addrs("192.168.1.5"), ["192.168.1.5"])
        self.assertEqual(self.addrs("::1"), ["::1"])

    def test_cidr_excludes_network_and_broadcast(self):
        a = self.addrs("192.168.1.0/29")
        self.assertEqual((a[0], a[-1], len(a)), ("192.168.1.1", "192.168.1.6", 6))
        self.assertEqual(self.addrs("10.0.0.4/31"), ["10.0.0.4", "10.0.0.5"])
        self.assertEqual(self.addrs("10.0.0.9/32"), ["10.0.0.9"])
        self.assertEqual(len(self.addrs("10.0.0.0/24")), 254)

    def test_ranges(self):
        self.assertEqual(self.addrs("192.168.1.10-12"), ["192.168.1.10", "192.168.1.11", "192.168.1.12"])
        self.assertEqual(self.addrs("192.168.1.254-192.168.2.1"), ["192.168.1.254", "192.168.1.255", "192.168.2.0", "192.168.2.1"])

    def test_bad_ranges_and_networks(self):
        for bad in ("192.168.1.10-5", "10.0.0.1-::2", "10.0.0.0/33", "", "   "):
            with self.assertRaises(targets.TargetError, msg=bad):
                targets.expand(bad, resolver=fake_resolver({}))

    def test_size_limits(self):
        with self.assertRaises(targets.TargetError):
            targets.expand("10.0.0.0/16", max_hosts=1024)
        with self.assertRaises(targets.TargetError):
            targets.expand("10.0.0.1-10.0.10.1", max_hosts=100)
        self.assertEqual(len(self.addrs("10.0.0.0/16", max_hosts=70000)), 65534)
        with self.assertRaises(targets.TargetError):
            targets.parse_targets(["10.0.0.0/25", "10.0.1.0/25"], max_hosts=200)

    def test_hostnames(self):
        res = fake_resolver({"nas.lan": ["192.168.1.5", "192.168.1.5", "fe80::1"], "1-web.lan": ["10.0.0.7"]})
        t = targets.expand("nas.lan", resolver=res)
        self.assertEqual([(x.address, x.hostname) for x in t], [("192.168.1.5", "nas.lan"), ("fe80::1", "nas.lan")])
        self.assertEqual([x.address for x in targets.expand("1-web.lan", resolver=res)], ["10.0.0.7"])
        with self.assertRaises(targets.TargetError):
            targets.expand("ghost.lan", resolver=res)

    def test_resolved_address_cap(self):
        res = fake_resolver({"many.lan": ["10.0.0.%d" % i for i in range(1, 30)]})
        self.assertEqual(len(targets.expand("many.lan", resolver=res)), targets.MAX_RESOLVED)

    def test_parse_targets_dedupes(self):
        t = targets.parse_targets(["192.168.1.5", "192.168.1.4-6", "192.168.1.5"])
        self.assertEqual([x.address for x in t], ["192.168.1.5", "192.168.1.4", "192.168.1.6"])
        with self.assertRaises(targets.TargetError):
            targets.parse_targets([])

    def test_scope_guard(self):
        for ip in ("10.1.2.3", "172.16.0.9", "192.168.0.1", "127.0.0.1", "169.254.3.3", "100.64.1.1", "::1", "fe80::1", "fd00::5"):
            self.assertTrue(targets.in_scope(ip), ip)
        for ip in ("8.8.8.8", "203.0.113.5", "198.51.100.1", "172.32.0.1", "2001:db8::1", "1.1.1.1", "0.0.0.0", "224.0.0.1"):
            self.assertFalse(targets.in_scope(ip), ip)

    def test_scope_violations_lists_only_outside(self):
        t = [targets.Target("192.168.1.1"), targets.Target("8.8.4.4"), targets.Target("::1")]
        self.assertEqual(targets.scope_violations(t), ["8.8.4.4"])

    def test_private_hostname_resolving_to_public_is_caught(self):
        t = targets.expand("looks-internal.lan", resolver=fake_resolver({"looks-internal.lan": ["8.8.8.8"]}))
        self.assertEqual(targets.scope_violations(t), ["8.8.8.8"])


class PortTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ports.parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertEqual(ports.parse_ports(" 443 , 22 , 22 "), [22, 443])
        self.assertEqual(len(ports.parse_ports("-")), 65535)
        self.assertEqual(len(ports.parse_ports("all")), 65535)
        self.assertEqual(ports.parse_ports("1"), [1])
        self.assertEqual(ports.parse_ports("65535"), [65535])

    def test_top(self):
        self.assertEqual(len(ports.parse_ports("top100")), 100)
        self.assertEqual(ports.parse_ports("top3,22"), sorted({80, 23, 443, 22}))
        self.assertEqual(len(set(ports.top_ports(150))), len(ports.top_ports(150)))
        self.assertEqual(ports.top_ports(2), [80, 23])

    def test_errors(self):
        for bad in ("", "0", "65536", "80-70", "abc", "1-2-3", "22,,80", "-5", "80-", "topx"):
            with self.assertRaises(ports.PortError, msg=bad):
                ports.parse_ports(bad)

    def test_service_names(self):
        self.assertEqual(ports.service_name(22), "ssh")
        self.assertEqual(ports.service_name(6379), "redis")
        self.assertEqual(ports.service_name(54321), "unknown")


if __name__ == "__main__":
    unittest.main()
