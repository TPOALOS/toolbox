"""Port specifications, the built-in 'top ports' list and well-known service names."""

TOP_PORTS = [80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
             1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000,
             32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081,
             2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101, 144,
             7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646,
             49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37, 1000, 3001, 5001, 82, 10010, 1030, 9090, 2107,
             1024, 2103, 6004, 1801, 5050, 19, 8031, 1041, 255, 6379, 27017, 9200, 11211, 2375, 2379, 5984, 5985,
             5986, 8888, 9000, 9092, 15672, 1521, 5672, 6443, 10250, 3260, 4444, 50000]

SERVICES = {
    7: "echo", 9: "discard", 13: "daytime", 19: "chargen", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "rsftp",
    37: "time", 53: "dns", 79: "finger", 80: "http", 81: "http-alt", 82: "http-alt", 88: "kerberos", 106: "pop3pw",
    110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 144: "news",
    179: "bgp", 199: "smux", 389: "ldap", 427: "svrloc", 443: "https", 444: "snpp", 445: "smb", 465: "smtps", 513: "rlogin",
    514: "syslog/rsh", 515: "printer", 543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
    636: "ldaps", 646: "ldp", 853: "dns-over-tls", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1025: "msrpc",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 1900: "upnp", 2049: "nfs", 2121: "ftp-alt", 2375: "docker-api", 2379: "etcd",
    3000: "http-dev", 3128: "squid-proxy", 3260: "iscsi", 3306: "mysql", 3389: "rdp", 4444: "metasploit-default?", 5000: "http-alt",
    5001: "http-alt", 5060: "sip", 5432: "postgresql", 5666: "nrpe", 5672: "amqp", 5800: "vnc-http", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "kubernetes-api", 7070: "http-alt", 8000: "http-alt", 8008: "http-alt",
    8009: "ajp13", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch", 9443: "https-alt", 10000: "webmin", 10250: "kubelet", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 50000: "db2?",
}
TLS_PORTS = {443, 465, 563, 636, 853, 990, 993, 995, 2376, 5986, 6443, 8443, 9443, 10250}
HTTP_PORTS = {80, 81, 82, 3000, 5000, 5001, 7070, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 15672, 5984, 10000}


class PortError(ValueError):
    pass


def service_name(port):
    return SERVICES.get(port, "unknown")


def top_ports(n):
    seen, out = set(), []
    for p in TOP_PORTS:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out[:n]


def parse_ports(spec):
    """'22,80,8000-8100', '-' (all), 'top100' -> sorted unique list of ports."""
    spec = (spec or "").strip().lower()
    if not spec:
        raise PortError("empty port specification")
    if spec in ("-", "all"):
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if part.startswith("top") and part[3:].isdigit():
            ports.update(top_ports(int(part[3:])))
            continue
        lo, sep, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi) if sep else int(lo)
        except ValueError as exc:
            raise PortError("invalid port %r" % part) from exc
        if not (1 <= a <= 65535 and 1 <= b <= 65535) or a > b:
            raise PortError("invalid port range %r (ports are 1-65535)" % part)
        ports.update(range(a, b + 1))
    return sorted(ports)
