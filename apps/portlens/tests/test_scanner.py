import errno
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from portlens import scanner, targets

from . import servers

LOCAL = [targets.Target("127.0.0.1")]


def opts(**kw):
    base = dict(timeout=0.5, retries=0, concurrency=32, rate=2000, banner_wait=0.3)
    base.update(kw)
    return scanner.Options(**base)


def port_entry(result, port):
    return next((p for p in result.ports if p["port"] == port), None)


class RateLimiterTests(unittest.TestCase):
    def test_spacing_with_fake_clock(self):
        now, sleeps = [0.0], []

        def fake_sleep(s):
            sleeps.append(round(s, 3))
            now[0] += s

        rl = scanner.RateLimiter(10, clock=lambda: now[0], sleep=fake_sleep)
        for _ in range(5):
            rl.acquire()
        self.assertEqual(sleeps, [0.1, 0.1, 0.1, 0.1])   # first call needs no wait, then one slot per 0.1 s
        self.assertEqual(len(sleeps), 4)
        self.assertAlmostEqual(now[0], 0.4, places=2)

    def test_idle_time_does_not_create_bursts(self):
        now, sleeps = [0.0], []
        rl = scanner.RateLimiter(10, clock=lambda: now[0], sleep=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)))
        rl.acquire()
        now[0] += 100
        rl.acquire()
        rl.acquire()
        rl.acquire()
        self.assertEqual(len(sleeps), 2)

    def test_real_time_throttle_across_threads(self):
        rl = scanner.RateLimiter(100)
        start = time.monotonic()
        threads = [threading.Thread(target=lambda: [rl.acquire() for _ in range(10)]) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertGreaterEqual(time.monotonic() - start, 0.35)   # 40 events at 100/s take about 0.4 s


class OptionsTests(unittest.TestCase):
    def test_caps_are_enforced(self):
        for bad in (dict(concurrency=0), dict(concurrency=scanner.MAX_CONCURRENCY + 1), dict(rate=0),
                    dict(rate=scanner.MAX_RATE + 1), dict(timeout=0.0), dict(timeout=99), dict(retries=-1), dict(retries=6)):
            with self.assertRaises(ValueError, msg=bad):
                scanner.Options(**bad)
        scanner.Options(concurrency=scanner.MAX_CONCURRENCY, rate=scanner.MAX_RATE)


class ConnectStateTests(unittest.TestCase):
    def test_open_and_closed(self):
        srv = servers.banner_server(b"x")
        self.addCleanup(srv.close)
        state, ms = scanner.connect_state("127.0.0.1", srv.port, 1)
        self.assertEqual(state, "open")
        self.assertGreaterEqual(ms, 0)
        self.assertEqual(scanner.connect_state("127.0.0.1", servers.closed_port(), 1)[0], "closed")

    def test_filtered_when_no_answer(self):
        for err in (errno.EAGAIN, errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH):
            with mock.patch("socket.socket") as sock_cls:
                sock_cls.return_value.connect_ex.return_value = err
                self.assertEqual(scanner.connect_state("10.0.0.9", 80, 0.1), ("filtered", None), err)
        with mock.patch("socket.socket") as sock_cls:
            sock_cls.return_value.connect_ex.side_effect = socket.timeout()
            self.assertEqual(scanner.connect_state("10.0.0.9", 80, 0.1)[0], "filtered")
        with mock.patch("socket.socket") as sock_cls:
            sock_cls.return_value.connect_ex.return_value = errno.ECONNRESET
            self.assertEqual(scanner.connect_state("10.0.0.9", 80, 0.1)[0], "closed")

    def test_socket_is_always_closed(self):
        with mock.patch("socket.socket") as sock_cls:
            sock_cls.return_value.connect_ex.side_effect = OSError("boom")
            scanner.connect_state("10.0.0.9", 80, 0.1)
            sock_cls.return_value.close.assert_called()

    def test_ipv6_uses_inet6_family(self):
        with mock.patch("socket.socket") as sock_cls:
            sock_cls.return_value.connect_ex.return_value = 0
            scanner.connect_state("::1", 80, 0.1)
            self.assertEqual(sock_cls.call_args[0][0], socket.AF_INET6)


class ScanTests(unittest.TestCase):
    def serve(self, srv):
        self.addCleanup(srv.close)
        return srv

    def test_ssh_banner_service(self):
        srv = self.serve(servers.banner_server(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"))
        [r] = scanner.scan(LOCAL, [srv.port], opts())
        p = port_entry(r, srv.port)
        self.assertEqual((p["service"], p["product"], p["version"], p["via"]), ("ssh", "OpenSSH", "9.2p1", "banner"))
        self.assertTrue(r.up)

    def test_http_server_header(self):
        srv = self.serve(servers.HttpServer("nginx/1.22.1", powered_by="PHP/8.2.1"))
        [r] = scanner.scan(LOCAL, [srv.port], opts())
        p = port_entry(r, srv.port)
        self.assertEqual((p["service"], p["product"], p["version"]), ("http", "nginx", "1.22.1"))
        self.assertEqual((p["http"]["status"], p["http"]["powered_by"]), (200, "PHP/8.2.1"))

    def test_silent_port_is_reported_as_unknown(self):
        srv = self.serve(servers.silent_server())
        started = time.monotonic()
        [r] = scanner.scan(LOCAL, [srv.port], opts(timeout=0.4, banner_wait=0.2))
        self.assertEqual(port_entry(r, srv.port)["service"], "unknown")
        self.assertLess(time.monotonic() - started, 6)

    def test_closed_ports_are_counted_not_listed(self):
        srv = self.serve(servers.banner_server(b"220 smtp ready\r\n"))
        closed = [servers.closed_port() for _ in range(5)]
        [r] = scanner.scan(LOCAL, [srv.port] + closed, opts())
        self.assertEqual([p["port"] for p in r.ports], [srv.port])
        self.assertEqual((r.closed, r.filtered), (len(set(closed)), 0))

    def test_no_probes_mode_never_reads_or_sends(self):
        seen = []
        srv = self.serve(servers.TcpServer(lambda conn: seen.append(conn.recv(10) if False else "connected")))
        with mock.patch.object(scanner, "read_banner", side_effect=AssertionError("must not probe")), \
                mock.patch.object(scanner, "http_head", side_effect=AssertionError("must not probe")):
            [r] = scanner.scan(LOCAL, [srv.port, 22], opts(probes=False))
        p = port_entry(r, srv.port)
        self.assertEqual((p["state"], p["service"]), ("open", "unknown"))

    def test_many_ports_finish_quickly(self):
        start = time.monotonic()
        [r] = scanner.scan(LOCAL, list(range(40000, 40300)), opts(rate=5000, concurrency=100))
        self.assertEqual(r.closed + len(r.ports), 300)
        self.assertLess(time.monotonic() - start, 15)

    def test_results_keep_target_order_and_hostname(self):
        a, b = servers.banner_server(b"SSH-2.0-x\r\n"), servers.banner_server(b"+OK\r\n")
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        tg = [targets.Target("127.0.0.1", "local.test"), targets.Target("127.0.0.2")]
        res = scanner.scan(tg, [a.port, b.port], opts(), state_fn=lambda ad, p, t: ("open", 1.0) if ad == "127.0.0.1" else ("closed", 1.0),
                           probe_fn=lambda ad, p, h, o: {"service": "x", "banner": ""})
        self.assertEqual([r.address for r in res], ["127.0.0.1", "127.0.0.2"])
        self.assertEqual(res[0].hostname, "local.test")
        self.assertEqual(len(res[0].ports), 2)
        self.assertEqual((res[1].ports, res[1].closed, res[1].up), ([], 2, True))

    def test_discovery_marks_silent_hosts_down_and_skips_scanning(self):
        calls = []

        def state(addr, port, timeout):
            calls.append((addr, port))
            return "filtered", None

        [r] = scanner.scan(LOCAL, [80, 81, 82], opts(), state_fn=state)
        self.assertFalse(r.up)
        self.assertEqual({p for _a, p in calls} - set(scanner.DISCOVERY_PORTS), set())   # only discovery ports were touched

    def test_skip_discovery_scans_anyway(self):
        [r] = scanner.scan(LOCAL, [80], opts(discovery=False), state_fn=lambda a, p, t: ("filtered", None))
        self.assertFalse(r.up)
        self.assertEqual(r.filtered, 1)

    def test_discovery_finds_host_via_refused_port(self):
        state = lambda a, p, t: ("closed", 0.5) if p == 22 else ("filtered", None)
        [r] = scanner.scan(LOCAL, [9999], opts(), state_fn=state)
        self.assertTrue(r.up)

    def test_retries_only_for_silent_ports(self):
        counts = {}

        def state(addr, port, timeout):
            counts[port] = counts.get(port, 0) + 1
            return ("closed", 1.0) if port == 1 else ("filtered", None)

        scanner.scan(LOCAL, [1, 2], opts(retries=2, discovery=False), state_fn=state)
        self.assertEqual((counts[1], counts[2]), (1, 3))

    def test_concurrency_is_bounded(self):
        live, peak, lock = [0], [0], threading.Lock()

        def state(addr, port, timeout):
            with lock:
                live[0] += 1
                peak[0] = max(peak[0], live[0])
            time.sleep(0.01)
            with lock:
                live[0] -= 1
            return "closed", 1.0

        scanner.scan(LOCAL, list(range(1, 80)), opts(concurrency=5, discovery=False), state_fn=state)
        self.assertLessEqual(peak[0], 5)


@unittest.skipUnless(servers.have_openssl(), "openssl command not available")
class TlsScanTests(unittest.TestCase):
    def test_tls_service_details(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cert, key = servers.make_cert(tmp.name, cn="scan.test", san="DNS:scan.test")
        srv = servers.TlsServer(cert, key)
        self.addCleanup(srv.close)
        [r] = scanner.scan(LOCAL, [srv.port], opts(timeout=3))
        p = port_entry(r, srv.port)
        self.assertEqual(p["service"], "https" if p["http"] else "ssl/tls")
        self.assertIn(p["tls"]["version"], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(p["tls"]["cert"]["subject"]["CN"], "scan.test")
        self.assertTrue(p["tls"]["cert"]["self_signed"])
        self.assertEqual(p["http"]["server"], "tls-test/2.0")


if __name__ == "__main__":
    unittest.main()
