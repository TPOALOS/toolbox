"""Target parsing and the scope guard.

portlens is meant for auditing networks you own or administer. By default it refuses any
target outside private, loopback and link-local space; scanning public addresses needs an
explicit, deliberate opt-in.
"""
import ipaddress
import socket

SCOPE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "fc00::/7", "fe80::/10", "::1/128")]
MAX_RESOLVED = 8


class TargetError(ValueError):
    pass


class Target:
    def __init__(self, address, hostname=None):
        self.address, self.hostname = address, hostname

    def __repr__(self):
        return "Target(%r, %r)" % (self.address, self.hostname)


def in_scope(ip):
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in SCOPE_NETS if n.version == addr.version)


def scope_violations(targets):
    """Addresses that are outside private/loopback/link-local space."""
    return [t.address for t in targets if not in_scope(t.address)]


def _expand_range(spec, max_hosts):
    left, _, right = spec.partition("-")
    start = ipaddress.ip_address(left.strip())
    right = right.strip()
    if "." not in right and ":" not in right:          # 192.168.1.10-20 form
        base = left.strip().rsplit(".", 1)[0]
        end = ipaddress.ip_address("%s.%s" % (base, right))
    else:
        end = ipaddress.ip_address(right)
    if start.version != end.version or int(end) < int(start):
        raise TargetError("invalid range %r" % spec)
    if int(end) - int(start) + 1 > max_hosts:
        raise TargetError("range %r has more than %d hosts (raise --max-hosts if intended)" % (spec, max_hosts))
    return [str(ipaddress.ip_address(i)) for i in range(int(start), int(end) + 1)]


def expand(spec, max_hosts=1024, resolver=None):
    """Turn one target spec into a list of Target objects."""
    spec = spec.strip()
    if not spec:
        raise TargetError("empty target")
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise TargetError("invalid network %r" % spec) from exc
        count = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
        if count > max_hosts:
            raise TargetError("%s has %d hosts, more than --max-hosts %d" % (spec, count, max_hosts))
        hosts = net.hosts() if net.prefixlen < net.max_prefixlen - 1 or net.version == 6 else iter(net)
        return [Target(str(h)) for h in hosts]
    if "-" in spec and spec[0].isdigit() or ("-" in spec and ":" in spec):
        try:
            return [Target(a) for a in _expand_range(spec, max_hosts)]
        except ValueError as exc:
            if isinstance(exc, TargetError):
                raise
            # not a numeric range: fall through to hostname handling (hostnames may contain '-')
    try:
        return [Target(str(ipaddress.ip_address(spec)))]
    except ValueError:
        pass
    resolver = resolver or socket.getaddrinfo           # looked up at call time so it can be replaced
    try:
        infos = resolver(spec, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise TargetError("cannot resolve %r: %s" % (spec, exc)) from exc
    seen, out = set(), []
    for info in infos:
        addr = info[4][0].split("%")[0]
        if addr not in seen:
            seen.add(addr)
            out.append(Target(addr, spec))
    if not out:
        raise TargetError("%r did not resolve to any address" % spec)
    return out[:MAX_RESOLVED]


def parse_targets(specs, max_hosts=1024, resolver=None):
    """Expand all specs, de-duplicate by address, enforce the global host cap."""
    seen, out = set(), []
    for spec in specs:
        for t in expand(spec, max_hosts, resolver):
            if t.address not in seen:
                seen.add(t.address)
                out.append(t)
            if len(out) > max_hosts:
                raise TargetError("more than %d targets in total (raise --max-hosts if intended)" % max_hosts)
    if not out:
        raise TargetError("no targets given")
    return out
