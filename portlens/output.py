"""Rendering: nmap-style text, JSON and CSV."""
import csv
import io
import json
import time

from . import __version__


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def build_report(results, findings, meta):
    return {"tool": "portlens " + __version__, "meta": meta, "hosts": [r.to_dict() if hasattr(r, "to_dict") else r for r in results],
            "findings": [f.to_dict() for f in findings]}


def detail(p):
    parts = []
    if p.get("product"):
        parts.append(("%s %s" % (p["product"], p.get("version") or "")).strip())
    tls = p.get("tls")
    if tls:
        parts.append(tls.get("version") or "TLS")
        cert = tls.get("cert")
        if cert:
            bits = ["CN=%s" % (cert["subject"].get("CN") or "?"), "expires %s" % cert["not_after"][:10]]
            if cert["self_signed"]:
                bits.append("self-signed")
            parts.append(", ".join(bits))
    elif p.get("http") and not p.get("product"):
        parts.append("HTTP %s" % p["http"]["status"])
    if p.get("http") and p["http"].get("status") and p.get("product"):
        parts.append("HTTP %s" % p["http"]["status"])
    return "; ".join(parts)


def render_text(report, show_closed=False):
    out = ["portlens scan report"]
    meta = report["meta"]
    out.append("%d host(s) scanned, %d port(s) each, %.1f s" % (meta["hosts"], meta["ports"], meta["duration_s"]))
    for h in report["hosts"]:
        out.append("")
        name = "%s (%s)" % (h["hostname"], h["address"]) if h["hostname"] else h["address"]
        if not h["up"]:
            out.append("%s: host seems down (no response; it may be filtered)" % name)
            continue
        lat = " (%.1f ms latency)" % h["latency_ms"] if h["latency_ms"] is not None else ""
        out.append("%s: host is up%s" % (name, lat))
        if h["ports"]:
            out.append("  %-10s %-6s %-14s %s" % ("PORT", "STATE", "SERVICE", "DETAIL"))
            for p in h["ports"]:
                out.append("  %-10s %-6s %-14s %s" % ("%d/tcp" % p["port"], p["state"], p.get("service", "unknown"), detail(p)))
        out.append("  Not shown: %d closed, %d filtered" % (h["closed"], h["filtered"]))
    out.append("")
    out.append("Findings (%d):" % len(report["findings"]))
    if not report["findings"]:
        out.append("  none")
    for f in report["findings"]:
        where = "%s:%d" % (f["address"], f["port"]) if f["port"] else f["address"]
        out.append("  [%-6s] %-22s %s  %s" % (f["severity"], f["rule"], where, f["title"]))
        if f["detail"]:
            out.append("           %s" % f["detail"])
    return "\n".join(out)


def render_json(report):
    return json.dumps(report, indent=2, default=str)


def render_csv(report):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["address", "hostname", "port", "state", "service", "product", "version", "tls_version", "cert_cn", "cert_expires"])
    for h in report["hosts"]:
        for p in h["ports"]:
            tls = p.get("tls") or {}
            cert = tls.get("cert") or {}
            w.writerow([h["address"], h["hostname"] or "", p["port"], p["state"], p.get("service", ""), p.get("product") or "",
                        p.get("version") or "", tls.get("version") or "", (cert.get("subject") or {}).get("CN") or "",
                        (cert.get("not_after") or "")[:10]])
    return buf.getvalue()
