"""Findings: built-in exposure rules, TLS checks and the allow/deny policy."""
import ipaddress
import json

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

RISKY_SERVICES = {
    "telnet": ("HIGH", "telnet-exposed", "Telnet sends everything, including passwords, unencrypted.", "Use SSH instead and close this port."),
    "docker-api": ("HIGH", "docker-api-exposed", "The Docker API on 2375 is unauthenticated and gives full control of the host.", "Bind it to localhost or require mutual TLS (2376)."),
    "redis": ("HIGH", "redis-exposed", "Redis is normally unauthenticated and can be abused to read or overwrite data.", "Bind to localhost or require authentication behind a firewall."),
    "memcached": ("HIGH", "memcached-exposed", "Memcached has no authentication and is reachable from the network.", "Bind to localhost or firewall the port."),
    "mongodb": ("HIGH", "mongodb-exposed", "MongoDB is reachable from the network; older defaults had no authentication.", "Enable auth and restrict access to application hosts."),
    "elasticsearch": ("HIGH", "elasticsearch-exposed", "Elasticsearch is reachable from the network; its HTTP API can read and delete data.", "Enable security and restrict access."),
    "etcd": ("HIGH", "etcd-exposed", "etcd holds cluster secrets; exposure can mean full cluster compromise.", "Require client certificates and restrict access."),
    "vnc": ("HIGH", "vnc-exposed", "VNC gives remote desktop access with weak authentication.", "Tunnel it over SSH or a VPN."),
    "kubelet": ("HIGH", "kubelet-exposed", "The kubelet API can run commands in containers when authentication is lax.", "Restrict to the control plane and disable anonymous auth."),
    "mysql": ("MEDIUM", "database-exposed", "A MySQL/MariaDB server is reachable from the network.", "Restrict to application hosts with a firewall."),
    "postgresql": ("MEDIUM", "database-exposed", "A PostgreSQL server is reachable from the network.", "Restrict to application hosts with a firewall."),
    "mssql": ("MEDIUM", "database-exposed", "A Microsoft SQL Server is reachable from the network.", "Restrict to application hosts with a firewall."),
    "oracle": ("MEDIUM", "database-exposed", "An Oracle listener is reachable from the network.", "Restrict to application hosts with a firewall."),
    "couchdb": ("MEDIUM", "database-exposed", "CouchDB is reachable from the network.", "Restrict access and require authentication."),
    "rdp": ("MEDIUM", "rdp-exposed", "Remote Desktop is a frequent brute-force and ransomware entry point.", "Put it behind a VPN or gateway and enable NLA."),
    "smb": ("MEDIUM", "smb-exposed", "SMB file sharing is reachable; it is a common lateral-movement path.", "Restrict to the hosts that need it."),
    "netbios-ssn": ("MEDIUM", "smb-exposed", "NetBIOS/SMB is reachable; it is a common lateral-movement path.", "Restrict to the hosts that need it."),
    "ftp": ("MEDIUM", "ftp-exposed", "FTP is unencrypted, so credentials and files cross the network in clear text.", "Use SFTP or FTPS."),
    "rpcbind": ("MEDIUM", "rpcbind-exposed", "rpcbind reveals RPC services and is rarely needed externally.", "Firewall it."),
    "amqp": ("LOW", "broker-exposed", "A message broker is reachable from the network.", "Restrict access and enable authentication."),
}


class Finding:
    def __init__(self, severity, rule, address, port, title, detail=""):
        self.severity, self.rule, self.address, self.port, self.title, self.detail = severity, rule, address, port, title, detail

    def to_dict(self):
        return {"severity": self.severity, "rule": self.rule, "address": self.address, "port": self.port,
                "title": self.title, "detail": self.detail}


def is_loopback(address):
    return ipaddress.ip_address(address).is_loopback


def name_matches(name, patterns):
    """Certificate-style matching: a '*' covers exactly one leftmost label ('*.example.org' != 'a.b.example.org')."""
    labels = name.lower().rstrip(".").split(".")
    for pattern in patterns:
        pl = pattern.lower().rstrip(".").split(".")
        if len(pl) != len(labels):
            continue
        if pl[1:] == labels[1:] and (pl[0] == labels[0] or pl[0] == "*"):
            return True
    return False


def tls_findings(host, p, hostname=None):
    out, tls = [], p.get("tls")
    if not tls:
        return out
    addr, port = host["address"], p["port"]
    if tls.get("version") in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        out.append(Finding("MEDIUM", "legacy-tls", addr, port, "Server negotiates %s" % tls["version"],
                           "TLS 1.0 and 1.1 are deprecated; require TLS 1.2 or newer."))
    cert = tls.get("cert")
    if not cert:
        return out
    cn = (cert["subject"].get("CN") or "?")
    if cert["expired"]:
        out.append(Finding("HIGH", "cert-expired", addr, port, "Certificate for %s expired %d day(s) ago" % (cn, -cert["days_left"]),
                           "Clients will reject or warn; renew the certificate."))
    elif cert["not_yet_valid"]:
        out.append(Finding("MEDIUM", "cert-not-yet-valid", addr, port, "Certificate for %s is not valid yet" % cn, "Check the clock and the certificate dates."))
    elif cert["days_left"] < 14:
        out.append(Finding("HIGH", "cert-expiring", addr, port, "Certificate for %s expires in %d day(s)" % (cn, cert["days_left"]), "Renew it now."))
    elif cert["days_left"] < 30:
        out.append(Finding("MEDIUM", "cert-expiring", addr, port, "Certificate for %s expires in %d day(s)" % (cn, cert["days_left"]), "Schedule renewal."))
    if cert["self_signed"]:
        out.append(Finding("LOW", "self-signed-cert", addr, port, "Self-signed certificate (%s)" % cn,
                           "Fine for internal tools, but clients cannot verify it."))
    if hostname:
        names = list(cert.get("san") or []) or ([cn] if cn != "?" else [])
        if names and not name_matches(hostname, names):
            out.append(Finding("MEDIUM", "cert-name-mismatch", addr, port, "Certificate does not cover %s" % hostname,
                               "Names on the certificate: %s" % ", ".join(names[:5])))
    return out


def risk_findings(hosts, include_loopback=False):
    """Built-in exposure rules. Loopback hosts are skipped by default (local services are normal)."""
    out = []
    for h in hosts:
        loop = is_loopback(h["address"])
        for p in h["ports"]:
            if p.get("state") != "open":
                continue
            if not loop or include_loopback:
                rule = RISKY_SERVICES.get(p.get("service"))
                if rule:
                    out.append(Finding(rule[0], rule[1], h["address"], p["port"], "%s on port %d" % (p["service"], p["port"]),
                                       rule[2] + " " + rule[3]))
            if p.get("protocol", "").startswith("1.") and p["protocol"] != "1.99":
                out.append(Finding("HIGH", "ssh-protocol-1", h["address"], p["port"], "SSH protocol %s offered" % p["protocol"],
                                   "SSH protocol 1 is broken; require protocol 2."))
            http = p.get("http") or {}
            for field in ("server", "powered_by"):
                value = http.get(field)
                if value and any(c.isdigit() for c in value) and "/" in value:
                    out.append(Finding("LOW", "version-disclosure", h["address"], p["port"], "%s header reveals %s" % (field.replace("_", "-"), value),
                                       "Version banners help attackers pick exploits; hide them if you can."))
            out.extend(tls_findings(h, p, h.get("hostname")))
    return out


# ---- policy ----------------------------------------------------------------------------

class PolicyError(ValueError):
    pass


def load_policy(text):
    """Parse and validate a policy JSON document."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise PolicyError("policy is not valid JSON: %s" % exc) from exc
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    unknown = set(data) - {"rules", "deny", "default_allow", "require"}
    if unknown:
        raise PolicyError("unknown policy key(s): %s" % ", ".join(sorted(unknown)))

    def ports(value, where):
        if not isinstance(value, list) or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in value):
            raise PolicyError("%s must be a list of ports (1-65535)" % where)
        return set(value)

    policy = {"rules": [], "deny": ports(data.get("deny", []), "deny"), "default_allow": ports(data.get("default_allow", []), "default_allow"),
              "require": ports(data.get("require", []), "require")}
    for i, rule in enumerate(data.get("rules", [])):
        if not isinstance(rule, dict) or "targets" not in rule:
            raise PolicyError("rules[%d] needs a 'targets' list" % i)
        targets = rule["targets"] if isinstance(rule["targets"], list) else [rule["targets"]]
        nets = []
        for t in targets:
            try:
                nets.append(("net", ipaddress.ip_network(str(t), strict=False)))
            except ValueError:
                nets.append(("name", str(t).lower()))
        policy["rules"].append({"targets": nets, "allow": ports(rule.get("allow", []), "rules[%d].allow" % i)})
    return policy


def _matches(rule, host):
    addr = ipaddress.ip_address(host["address"])
    for kind, value in rule["targets"]:
        if kind == "net" and addr.version == value.version and addr in value:
            return True
        if kind == "name" and (host.get("hostname") or "").lower() == value:
            return True
    return False


def policy_findings(hosts, policy):
    out = []
    for h in hosts:
        allowed = set(policy["default_allow"])
        for rule in policy["rules"]:
            if _matches(rule, h):
                allowed |= rule["allow"]
        open_ports = {p["port"] for p in h["ports"] if p.get("state") == "open"}
        for port in sorted(open_ports):
            if port in policy["deny"]:
                out.append(Finding("HIGH", "forbidden-port-open", h["address"], port, "Port %d is open but forbidden by policy" % port,
                                   "The policy lists this port under 'deny'."))
            elif port not in allowed:
                out.append(Finding("MEDIUM", "unexpected-open-port", h["address"], port, "Port %d is open but not allowed by policy" % port,
                                   "Close it, or add it to the policy if the exposure is intended."))
        if h["up"]:
            for port in sorted(policy["require"] - open_ports):
                out.append(Finding("MEDIUM", "required-port-closed", h["address"], port, "Required port %d is not open" % port,
                                   "A service that should be reachable is not responding."))
    return out


def sort_findings(findings):
    return sorted(findings, key=lambda f: (SEV_ORDER[f.severity], f.address, f.port or 0, f.rule))
