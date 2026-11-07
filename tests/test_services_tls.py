import datetime
import os
import random
import ssl
import tempfile
import unittest

from portlens import services, tlsinfo

from . import der, servers

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 6, 1, tzinfo=UTC)


class ServiceTests(unittest.TestCase):
    def test_split_product(self):
        self.assertEqual(services.split_product("nginx/1.22.1"), ("nginx", "1.22.1"))
        self.assertEqual(services.split_product("OpenSSH_9.2p1 Debian-2"), ("OpenSSH", "9.2p1"))
        self.assertEqual(services.split_product("Apache/2.4.57 (Debian)"), ("Apache", "2.4.57"))
        self.assertEqual(services.split_product("Microsoft-IIS/10.0"), ("Microsoft-IIS", "10.0"))
        self.assertEqual(services.split_product("custom"), ("custom", None))

    def test_ssh(self):
        r = services.identify(22, b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")
        self.assertEqual((r["service"], r["product"], r["version"], r["protocol"]), ("ssh", "OpenSSH", "9.2p1", "2.0"))
        r = services.identify(2222, b"SSH-1.5-OldServer_1.2\r\n")
        self.assertEqual((r["service"], r["protocol"]), ("ssh", "1.5"))
        self.assertEqual(services.identify(2200, b"SSH-2.0-dropbear_2022.83\r\n")["product"], "dropbear")

    def test_banner_services(self):
        cases = [
            (21, b"220 (vsFTPd 3.0.5)\r\n", "ftp"), (25, b"220 mail.example ESMTP Postfix\r\n", "smtp"),
            (2525, b"220 relay.example SMTP ready\r\n", "smtp"), (110, b"+OK POP3 ready\r\n", "pop3"),
            (143, b"* OK IMAP4rev1 ready\r\n", "imap"), (5900, b"RFB 003.008\n", "vnc"), (23, b"\xff\xfd\x18\xff\xfd\x20", "telnet"),
            (6379, b"-NOAUTH Authentication required.\r\n", "redis"), (5672, b"AMQP\x00\x00\x09\x01", "amqp"),
        ]
        for port, banner, expected in cases:
            self.assertEqual(services.identify(port, banner)["service"], expected, banner)
        self.assertEqual(services.identify(25, b"220 mail ESMTP Postfix\r\n")["product"], "Postfix")
        self.assertEqual(services.identify(21, b"220 ProFTPD Server ready\r\n")["product"], "ProFTPD")

    def test_mysql_handshake(self):
        payload = b"\x0a" + b"8.0.36-0ubuntu0.22.04.1\x00" + b"\x00" * 30
        banner = len(payload).to_bytes(3, "little") + b"\x00" + payload
        r = services.identify(3306, banner)
        self.assertEqual((r["service"], r["product"], r["version"]), ("mysql", "MySQL", "8.0.36"))
        maria = b"\x0a5.5.5-10.6.12-MariaDB\x00" + b"\x00" * 30
        r = services.identify(3306, len(maria).to_bytes(3, "little") + b"\x00" + maria)
        self.assertEqual(r["product"], "MariaDB")

    def test_http_response(self):
        raw = b"HTTP/1.1 301 Moved\r\nServer: nginx/1.22.1\r\nX-Powered-By: PHP/8.2.1\r\nLocation: https://h/\r\n\r\n"
        h = services.parse_http_response(raw)
        self.assertEqual((h["status"], h["server"], h["powered_by"], h["location"]), (301, "nginx/1.22.1", "PHP/8.2.1", "https://h/"))
        r = services.identify(80, b"", h, None)
        self.assertEqual((r["service"], r["product"], r["version"], r["via"]), ("http", "nginx", "1.22.1", "http"))
        self.assertEqual(services.identify(8443, b"", h, {"version": "TLSv1.3"})["service"], "https")
        self.assertIsNone(services.parse_http_response(b"SSH-2.0-x"))
        self.assertIsNone(services.parse_http_response(b"HTTP/9 nope"))

    def test_tls_and_fallbacks(self):
        self.assertEqual(services.identify(443, b"", None, {"version": "TLSv1.3"})["service"], "https")
        self.assertEqual(services.identify(54321, b"", None, {"version": "TLSv1.2"})["service"], "ssl/tls")
        self.assertEqual(services.identify(22, b"")["via"], "port")
        self.assertEqual(services.identify(54321, b"\x01\x02garbage")["service"], "unknown")

    def test_printable(self):
        self.assertEqual(services.printable(b"hi\r\nthere\x00\xff"), "hi  there..")
        self.assertEqual(len(services.printable(b"a" * 500)), 120)


class DerCertTests(unittest.TestCase):
    def test_basic_fields(self):
        c = tlsinfo.parse_certificate(der.build_cert("host.test", org="Example Org", san=["host.test", "*.host.test"]), NOW)
        self.assertEqual(c["subject"], {"CN": "host.test", "O": "Example Org"})
        self.assertEqual(c["san"], ["host.test", "*.host.test"])
        self.assertTrue(c["self_signed"])
        self.assertFalse(c["expired"])
        self.assertEqual(c["not_before"][:10], "2024-01-01")
        self.assertEqual(c["days_left"], (datetime.datetime(2034, 1, 1, tzinfo=UTC) - NOW).days)

    def test_issuer_differs(self):
        c = tlsinfo.parse_certificate(der.build_cert("leaf.test", issuer="Some CA"), NOW)
        self.assertEqual((c["subject"]["CN"], c["issuer"]["CN"], c["self_signed"]), ("leaf.test", "Some CA", False))

    def test_expired_and_not_yet_valid(self):
        old = der.build_cert(not_before=datetime.datetime(2020, 1, 1, tzinfo=UTC), not_after=datetime.datetime(2021, 1, 1, tzinfo=UTC))
        c = tlsinfo.parse_certificate(old, NOW)
        self.assertTrue(c["expired"])
        self.assertLess(c["days_left"], 0)
        future = der.build_cert(not_before=datetime.datetime(2030, 1, 1, tzinfo=UTC), not_after=datetime.datetime(2031, 1, 1, tzinfo=UTC))
        self.assertTrue(tlsinfo.parse_certificate(future, NOW)["not_yet_valid"])

    def test_generalized_time_and_unicode_name_and_critical_san(self):
        c = tlsinfo.parse_certificate(der.build_cert("münchen.test", not_after=datetime.datetime(2055, 1, 1, tzinfo=UTC),
                                                     san=["a.test"], critical_san=True), NOW)
        self.assertEqual(c["subject"]["CN"], "münchen.test")
        self.assertEqual(c["not_after"][:4], "2055")
        self.assertEqual(c["san"], ["a.test"])

    def test_no_version_field_and_no_extensions(self):
        c = tlsinfo.parse_certificate(der.build_cert("v1.test", version=False), NOW)
        self.assertEqual((c["subject"]["CN"], c["san"]), ("v1.test", []))

    def test_long_form_lengths(self):
        c = tlsinfo.parse_certificate(der.build_cert("x" * 300 + ".test", san=["s%03d.test" % i for i in range(60)]), NOW)
        self.assertEqual(len(c["san"]), 60)
        self.assertTrue(c["subject"]["CN"].startswith("xxx"))

    def test_malformed_input_only_raises_value_error(self):
        good = der.build_cert("fuzz.test", san=["fuzz.test"])
        rng = random.Random(11)
        for cut in range(0, len(good), 2):
            try:
                tlsinfo.parse_certificate(good[:cut], NOW)
            except ValueError:
                pass
        for _ in range(1500):
            data = bytearray(good)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                tlsinfo.parse_certificate(bytes(data), NOW)
            except ValueError:
                pass
        for junk in (b"", b"\x00", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"hello world" * 10, bytes(rng.randrange(256) for _ in range(200))):
            with self.assertRaises(ValueError):
                tlsinfo.parse_certificate(junk, NOW)


class DerEdgeTests(unittest.TestCase):
    def test_empty_extensions_element_is_a_value_error(self):
        good = der.build_cert("edge.test", san=["edge.test"])
        # replace the [3] extensions content by an empty element: 0xA3 0x00
        tbs_end = good.index(b"\xa3")
        broken = good[:tbs_end] + b"\xa3\x00"
        broken = der.seq(der.tlv(0x30, broken[4:] if broken[:1] == b"\x30" else broken), der.seq(der.OID_SIG), der.tlv(3, b"\x00\x01"))
        with self.assertRaises(ValueError):
            tlsinfo.parse_certificate(broken, NOW)


@unittest.skipUnless(servers.have_openssl(), "openssl command not available")
class LiveTlsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cert, self.key = servers.make_cert(tmp.name, cn="portlens.test", san="DNS:portlens.test,DNS:alt.test")

    def test_real_certificate_parses_and_matches_ssl_module(self):
        with open(self.cert) as fh:
            der_bytes = ssl.PEM_cert_to_DER_cert(fh.read())
        c = tlsinfo.parse_certificate(der_bytes)
        self.assertEqual(c["subject"], {"CN": "portlens.test", "O": "PortlensTest"})
        self.assertEqual(sorted(c["san"]), ["alt.test", "portlens.test"])
        self.assertTrue(c["self_signed"])
        self.assertIn(c["days_left"], (29, 30))

    def test_probe_tls_server(self):
        srv = servers.TlsServer(self.cert, self.key)
        self.addCleanup(srv.close)
        info = tlsinfo.tls_probe("127.0.0.1", srv.port, 3, "portlens.test",
                                 http_head=b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
        self.assertIn(info["version"], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(info["cert"]["subject"]["CN"], "portlens.test")
        self.assertIn(b"tls-test/2.0", info["http_raw"])

    def test_probe_non_tls_port_returns_none(self):
        plain = servers.banner_server(b"hello\r\n")
        self.addCleanup(plain.close)
        self.assertIsNone(tlsinfo.tls_probe("127.0.0.1", plain.port, 1))
        self.assertIsNone(tlsinfo.tls_probe("127.0.0.1", servers.closed_port(), 1))


if __name__ == "__main__":
    unittest.main()
