"""Compare two saved scans: what appeared, what disappeared, what changed."""


def _label(p):
    parts = [p.get("service") or "unknown"]
    if p.get("product"):
        parts.append(p["product"])
    if p.get("version"):
        parts.append(p["version"])
    return " ".join(parts)


def _cert(p):
    cert = ((p.get("tls") or {}).get("cert")) or {}
    return (cert.get("subject", {}).get("CN"), cert.get("not_after"))


def diff_results(old, new):
    """old/new: dicts as written by `portlens scan --save`."""
    oh = {h["address"]: h for h in old["hosts"] if h["up"]}
    nh = {h["address"]: h for h in new["hosts"] if h["up"]}
    out = {"new_hosts": [], "gone_hosts": sorted(set(oh) - set(nh)), "changes": []}
    for addr in sorted(set(nh) - set(oh)):
        out["new_hosts"].append({"address": addr, "open_ports": [p["port"] for p in nh[addr]["ports"]]})
    for addr in sorted(set(oh) & set(nh)):
        o = {p["port"]: p for p in oh[addr]["ports"]}
        n = {p["port"]: p for p in nh[addr]["ports"]}
        change = {"address": addr, "opened": sorted(set(n) - set(o)), "closed": sorted(set(o) - set(n)), "changed": [], "certificates": []}
        for port in sorted(set(o) & set(n)):
            if _label(o[port]) != _label(n[port]):
                change["changed"].append({"port": port, "from": _label(o[port]), "to": _label(n[port])})
            if _cert(o[port]) != _cert(n[port]):
                change["certificates"].append({"port": port, "from": _cert(o[port]), "to": _cert(n[port])})
        if any(change[k] for k in ("opened", "closed", "changed", "certificates")):
            out["changes"].append(change)
    return out


def has_exposure_growth(d):
    return bool(d["new_hosts"] and any(h["open_ports"] for h in d["new_hosts"])) or any(c["opened"] for c in d["changes"])


def render_diff(d):
    lines = []
    for h in d["new_hosts"]:
        lines.append("+ NEW HOST %s (open: %s)" % (h["address"], ", ".join(map(str, h["open_ports"])) or "none"))
    for a in d["gone_hosts"]:
        lines.append("- host no longer responding: %s" % a)
    for c in d["changes"]:
        lines.append(c["address"])
        lines += ["  + port %d/tcp opened" % p for p in c["opened"]]
        lines += ["  - port %d/tcp closed" % p for p in c["closed"]]
        lines += ["  ~ port %d/tcp: %s -> %s" % (x["port"], x["from"], x["to"]) for x in c["changed"]]
        lines += ["  ~ port %d/tcp certificate changed: %s -> %s" % (x["port"], x["from"], x["to"]) for x in c["certificates"]]
    return "\n".join(lines) if lines else "No differences."
