"""The scan engine: polite TCP connect scanning, discovery, and light service probes.

Deliberately limited: plain connect() scans only (no raw packets, no spoofing, no stealth or evasion),
rate limited, with hard caps on speed and concurrency. Probes read banners, send one HTTP HEAD and perform
a TLS handshake; nothing here tries to exploit, guess passwords or test vulnerabilities.
"""
import errno
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import services, tlsinfo
from .ports import HTTP_PORTS, TLS_PORTS

MAX_CONCURRENCY = 1000
MAX_RATE = 5000
DISCOVERY_PORTS = (443, 80, 22, 445, 3389, 8080, 53)
USER_AGENT = "portlens/1.0 (attack-surface audit by the network owner)"


class Options:
    def __init__(self, timeout=1.0, retries=1, concurrency=128, rate=300, probes=True, discovery=True, banner_wait=0.6):
        if not 0 < concurrency <= MAX_CONCURRENCY:
            raise ValueError("concurrency must be between 1 and %d" % MAX_CONCURRENCY)
        if not 0 < rate <= MAX_RATE:
            raise ValueError("rate must be between 1 and %d connections per second" % MAX_RATE)
        if not 0.05 <= timeout <= 30:
            raise ValueError("timeout must be between 0.05 and 30 seconds")
        if not 0 <= retries <= 5:
            raise ValueError("retries must be between 0 and 5")
        self.timeout, self.retries, self.concurrency, self.rate = timeout, retries, concurrency, rate
        self.probes, self.discovery, self.banner_wait = probes, discovery, banner_wait


class RateLimiter:
    """Evenly spaces events: at most `rate` acquisitions per second across all threads."""

    def __init__(self, rate, clock=time.monotonic, sleep=time.sleep):
        self.interval, self.clock, self.sleep = 1.0 / rate, clock, sleep
        self._next, self._lock = 0.0, threading.Lock()

    def acquire(self):
        with self._lock:
            now = self.clock()
            slot = max(self._next, now)
            self._next = slot + self.interval
            wait = slot - now
        if wait > 0:
            self.sleep(wait)


def connect_state(addr, port, timeout):
    """Return (state, latency_ms): open, closed (refused/reset) or filtered (no answer)."""
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.monotonic()
    try:
        err = sock.connect_ex((addr, port))
    except (socket.timeout, OSError):
        return "filtered", None
    finally:
        sock.close()
    ms = (time.monotonic() - start) * 1000
    if err == 0:
        return "open", ms
    if err in (errno.ECONNREFUSED, errno.ECONNRESET):
        return "closed", ms
    return "filtered", None


def read_banner(addr, port, wait, timeout):
    """Passively wait for a server-initiated banner. Sends nothing."""
    try:
        with socket.create_connection((addr, port), timeout=timeout) as s:
            s.settimeout(wait)
            return s.recv(1024)
    except (OSError, socket.timeout):
        return b""


def http_head(addr, port, host, timeout):
    request = ("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n" % (host, USER_AGENT)).encode()
    try:
        with socket.create_connection((addr, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(request)
            return s.recv(4096)
    except (OSError, socket.timeout):
        return b""


def probe_port(addr, port, hostname, opts):
    """Identify what is listening on an open port. Returns a dict of extra result fields."""
    info = {"banner": "", "http": None, "tls": None}
    host = hostname or addr
    banner = b""
    if port not in TLS_PORTS:
        banner = read_banner(addr, port, opts.banner_wait, opts.timeout)
    raw_http = b""
    if not banner and port not in TLS_PORTS:
        raw_http = http_head(addr, port, host, opts.timeout)
    http = services.parse_http_response(banner or raw_http)
    tls = None
    if not banner and not http:
        head = ("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n" % (host, USER_AGENT)).encode()
        tls = tlsinfo.tls_probe(addr, port, opts.timeout, hostname, http_head=head)
        if tls and tls.get("http_raw"):
            http = services.parse_http_response(tls["http_raw"])
    shown = banner or raw_http or (tls or {}).get("http_raw", b"")
    info["banner"] = services.printable(shown.split(b"\r\n\r\n")[0] if http else shown, 100)
    if http:
        info["http"] = {k: http[k] for k in ("status", "server", "powered_by", "location")}
    if tls:
        info["tls"] = {k: tls.get(k) for k in ("version", "cipher", "cert", "cert_error")}
    ident = services.identify(port, banner, http, tls)
    info.update(service=ident["service"], product=ident["product"], version=ident["version"], via=ident["via"])
    if ident.get("protocol"):
        info["protocol"] = ident["protocol"]
    return info


class HostResult:
    def __init__(self, address, hostname=None):
        self.address, self.hostname = address, hostname
        self.up, self.latency_ms = False, None
        self.ports, self.closed, self.filtered = [], 0, 0

    def to_dict(self):
        return {"address": self.address, "hostname": self.hostname, "up": self.up,
                "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
                "closed": self.closed, "filtered": self.filtered,
                "ports": sorted(self.ports, key=lambda p: p["port"])}


def scan(targets, ports, opts=None, progress=None, state_fn=connect_state, probe_fn=probe_port):
    """Scan all targets. Returns a list of HostResult (hosts that are down are included with up=False)."""
    opts = opts or Options()
    limiter = RateLimiter(opts.rate)
    results = {t.address: HostResult(t.address, t.hostname) for t in targets}
    lock = threading.Lock()

    def check(addr, port):
        state, ms = "filtered", None
        for _ in range(opts.retries + 1):
            limiter.acquire()
            state, ms = state_fn(addr, port, opts.timeout)
            if state != "filtered":
                break
        return state, ms

    def alive(t):
        if not opts.discovery:
            return True
        for port in DISCOVERY_PORTS:
            limiter.acquire()
            state, ms = state_fn(t.address, port, min(opts.timeout, 0.6))
            if state != "filtered":
                with lock:
                    results[t.address].up, results[t.address].latency_ms = True, ms
                return True
        return False

    with ThreadPoolExecutor(max_workers=opts.concurrency) as pool:
        up = [t for t, ok in zip(targets, pool.map(alive, targets)) if ok]
        jobs = [(t, p) for t in up for p in ports]
        found = []
        for (t, port), (state, ms) in zip(jobs, pool.map(lambda j: check(j[0].address, j[1]), jobs)):
            r = results[t.address]
            if state == "open":
                found.append((t, port))
            elif state == "closed":
                r.closed += 1
            else:
                r.filtered += 1
            if state != "filtered":
                r.up = True
                if ms is not None and (r.latency_ms is None or ms < r.latency_ms):
                    r.latency_ms = ms
            if progress:
                progress(len(found))
        for t, port in found:
            results[t.address].ports.append({"port": port, "state": "open", "service": "unknown"})
        if opts.probes:
            details = pool.map(lambda tp: probe_fn(tp[0].address, tp[1], tp[0].hostname, opts), found)
            for (t, port), extra in zip(found, details):
                entry = next(p for p in results[t.address].ports if p["port"] == port)
                entry.update(extra)
        else:
            for t, port in found:
                for entry in results[t.address].ports:
                    entry["service"] = services.service_name(entry["port"])
        for t in up:
            if results[t.address].ports:
                results[t.address].up = True
    return [results[t.address] for t in targets]
