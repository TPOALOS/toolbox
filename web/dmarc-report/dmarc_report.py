#!/usr/bin/env python3
"""dmarc-report: summarise DMARC aggregate report XML files, offline.

Accepts plain XML, .gz and .zip (detected by content, not extension). Parsing is
defensive: DOCTYPE and ENTITY declarations are rejected before the XML parser
sees the data (no entity expansion), and every read is size capped.

Exit codes: 0 no failing mail, 1 some mail failed DMARC, 2 usage or input error.
"""
import argparse
import datetime
import gzip
import io
import ipaddress
import json
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET
import zipfile

VERSION = "1.0.0"
MAX_COMPRESSED = 25 * 1024 * 1024
MAX_XML = 50 * 1024 * 1024
MAX_ZIP_MEMBERS = 50
MAX_RECORDS = 500000
MAX_COUNT = 10 ** 9


class ReportError(Exception):
    pass


def clean(s, limit=100):
    s = "" if s is None else str(s)
    s = "".join(ch if ch.isprintable() else "?" for ch in s.strip())
    return s if len(s) <= limit else s[:limit - 3] + "..."


# ------------------------------------------------------------ reading


def read_limited(stream, cap):
    data = stream.read(cap + 1)
    if len(data) > cap:
        raise ReportError("decompressed data larger than %d bytes" % cap)
    return data


def unpack(data):
    """Return a list of XML byte strings from raw/gzip/zip file content."""
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                return [read_limited(gz, MAX_XML)]
        except (OSError, EOFError, ValueError) as exc:
            raise ReportError("bad gzip data: %s" % clean(exc, 60))
    if data[:4] == b"PK\x03\x04":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ReportError("bad zip file: %s" % clean(exc, 60))
        out, total = [], 0
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_ZIP_MEMBERS:
            raise ReportError("zip has more than %d members" % MAX_ZIP_MEMBERS)
        for info in infos:
            if info.file_size > MAX_XML:
                raise ReportError("zip member larger than %d bytes" % MAX_XML)
            try:
                with zf.open(info) as f:
                    chunk = read_limited(f, MAX_XML)
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, ValueError) as exc:
                raise ReportError("cannot read zip member: %s" % clean(exc, 60))
            total += len(chunk)
            if total > MAX_XML:
                raise ReportError("zip contents larger than %d bytes" % MAX_XML)
            if chunk.lstrip()[:5] in (b"<?xml", b"<feed") or chunk.lstrip()[:1] == b"<" or chunk[:2] in (b"\xff\xfe", b"\xfe\xff"):
                out.append(chunk)
        if not out:
            raise ReportError("zip contains no XML")
        return out
    return [data]


def to_text(raw):
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace")


DOCTYPE_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.I)


def parse_xml(raw):
    text = to_text(raw)
    if DOCTYPE_RE.search(text) or DOCTYPE_RE.search(text.replace("\x00", "")):
        raise ReportError("DOCTYPE/ENTITY declarations are rejected (entity expansion risk)")
    if "\x00" in text:
        raise ReportError("not text XML (NUL bytes)")
    # strip an encoding declaration so str input is accepted
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ReportError("XML parse error: %s" % clean(exc, 80))
    except (ValueError, RecursionError, MemoryError) as exc:
        raise ReportError("XML rejected: %s" % clean(exc, 80))


def read_file(path):
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ReportError("not a regular file")
    if st.st_size > MAX_COMPRESSED:
        raise ReportError("file larger than %d bytes" % MAX_COMPRESSED)
    with open(path, "rb") as f:
        data = f.read(MAX_COMPRESSED + 1)
    if len(data) > MAX_COMPRESSED:
        raise ReportError("file larger than %d bytes" % MAX_COMPRESSED)
    return data


# ------------------------------------------------------------ parsing


def local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def child(el, name):
    if el is None:
        return None
    for c in el:
        if local(c.tag) == name:
            return c
    return None


def text_of(el, name, default=""):
    c = child(el, name)
    if c is None or c.text is None:
        return default
    return c.text.strip()


def to_int(s, default=None):
    try:
        v = int(str(s).strip())
    except (ValueError, TypeError):
        return default
    return v


def norm_result(s):
    s = (s or "").strip().lower()
    return s if s else "none"


def parse_report(root):
    if local(root.tag) != "feedback":
        raise ReportError("root element is %r, expected 'feedback'" % clean(local(root.tag), 30))
    meta = child(root, "report_metadata")
    pol = child(root, "policy_published")
    dr = child(meta, "date_range")
    rep = {
        "org": clean(text_of(meta, "org_name"), 80) or "(unknown)",
        "report_id": clean(text_of(meta, "report_id"), 80),
        "begin": to_int(text_of(dr, "begin")),
        "end": to_int(text_of(dr, "end")),
        "policy": {k: clean(text_of(pol, k), 40) for k in ("domain", "adkim", "aspf", "p", "sp", "pct")},
        "records": [],
        "skipped": 0,
    }
    for rec in root:
        if local(rec.tag) != "record":
            continue
        if len(rep["records"]) >= MAX_RECORDS:
            raise ReportError("more than %d records" % MAX_RECORDS)
        row = child(rec, "row")
        pe = child(row, "policy_evaluated")
        ident = child(rec, "identifiers")
        auth = child(rec, "auth_results")
        count = to_int(text_of(row, "count"))
        ip = clean(text_of(row, "source_ip"), 60)
        if count is None or count < 0 or count > MAX_COUNT or not ip:
            rep["skipped"] += 1
            continue
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            ip = "invalid:" + ip[:40]
        dkim_auth = []
        for d in (auth if auth is not None else []):
            if local(d.tag) == "dkim":
                dkim_auth.append({"domain": clean(text_of(d, "domain"), 80),
                                  "selector": clean(text_of(d, "selector"), 40),
                                  "result": norm_result(text_of(d, "result"))})
        spf_auth = []
        for s in (auth if auth is not None else []):
            if local(s.tag) == "spf":
                spf_auth.append({"domain": clean(text_of(s, "domain"), 80),
                                 "result": norm_result(text_of(s, "result"))})
        rep["records"].append({
            "ip": ip,
            "count": count,
            "disposition": norm_result(text_of(pe, "disposition")),
            "dkim": norm_result(text_of(pe, "dkim")),
            "spf": norm_result(text_of(pe, "spf")),
            "header_from": clean(text_of(ident, "header_from"), 80),
            "envelope_from": clean(text_of(ident, "envelope_from"), 80),
            "dkim_auth": dkim_auth,
            "spf_auth": spf_auth,
        })
    return rep


def load_reports(paths):
    """Return (reports, errors)."""
    reports, errors = [], []
    for p in paths:
        label = clean(os.path.basename(p), 60) or clean(p, 60)
        try:
            data = read_file(p)
            for raw in unpack(data):
                reports.append(dict(parse_report(parse_xml(raw)), file=label))
        except (OSError, ReportError) as exc:
            errors.append("%s: %s" % (label, clean(exc, 120)))
    return reports, errors


# ------------------------------------------------------------ summary


def dmarc_pass(r):
    return r["dkim"] == "pass" or r["spf"] == "pass"


def classify(src):
    """Heuristic hint for a source that has failing mail."""
    spf_raw = src["spf_auth_pass"] > 0
    dkim_raw = src["dkim_auth_pass"] > 0
    if spf_raw or dkim_raw:
        what = " and ".join(x for x, ok in (("SPF", spf_raw), ("DKIM", dkim_raw)) if ok)
        return "misaligned-legit?", "%s pass for another domain but is not aligned with the From domain: likely a third-party sender to fix" % what
    return "suspicious", "no SPF or DKIM pass at all: spoofing, forwarding, or an unconfigured sender"


def summarise(reports):
    sources = {}
    total = passed = spf_ok = dkim_ok = 0
    disp = {}
    begins = [r["begin"] for r in reports if r["begin"]]
    ends = [r["end"] for r in reports if r["end"]]
    for rep in reports:
        for r in rep["records"]:
            n = r["count"]
            total += n
            s = sources.setdefault(r["ip"], {
                "ip": r["ip"], "messages": 0, "dmarc_pass": 0, "dmarc_fail": 0,
                "spf_aligned_pass": 0, "dkim_aligned_pass": 0,
                "spf_auth_pass": 0, "dkim_auth_pass": 0,
                "dispositions": {}, "header_from": set(), "reporters": set()})
            s["messages"] += n
            ok = dmarc_pass(r)
            s["dmarc_pass" if ok else "dmarc_fail"] += n
            if ok:
                passed += n
            if r["spf"] == "pass":
                s["spf_aligned_pass"] += n
                spf_ok += n
            if r["dkim"] == "pass":
                s["dkim_aligned_pass"] += n
                dkim_ok += n
            if any(a["result"] == "pass" for a in r["spf_auth"]):
                s["spf_auth_pass"] += n
            if any(a["result"] == "pass" for a in r["dkim_auth"]):
                s["dkim_auth_pass"] += n
            s["dispositions"][r["disposition"]] = s["dispositions"].get(r["disposition"], 0) + n
            disp[r["disposition"]] = disp.get(r["disposition"], 0) + n
            if r["header_from"]:
                s["header_from"].add(r["header_from"])
            s["reporters"].add(rep["org"])
    src_list = []
    for s in sources.values():
        s["header_from"] = sorted(s["header_from"])
        s["reporters"] = sorted(s["reporters"])
        s["pass_rate"] = round(100.0 * s["dmarc_pass"] / s["messages"], 2) if s["messages"] else 0.0
        if s["dmarc_fail"]:
            s["verdict"], s["hint"] = classify(s)
        src_list.append(s)
    src_list.sort(key=lambda s: (-s["messages"], s["ip"]))

    def pct(x):
        return round(100.0 * x / total, 2) if total else 0.0

    return {
        "reports": len(reports),
        "reporters": sorted({r["org"] for r in reports}),
        "domains": sorted({r["policy"]["domain"] for r in reports if r["policy"]["domain"]}),
        "date_begin": iso(min(begins)) if begins else None,
        "date_end": iso(max(ends)) if ends else None,
        "total_messages": total,
        "dmarc_pass": passed,
        "dmarc_fail": total - passed,
        "pass_rate": pct(passed),
        "spf_aligned_rate": pct(spf_ok),
        "dkim_aligned_rate": pct(dkim_ok),
        "dispositions": dict(sorted(disp.items())),
        "skipped_records": sum(r["skipped"] for r in reports),
        "sources": src_list,
        "failing_sources": [s for s in src_list if s["dmarc_fail"]],
    }


def iso(ts):
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (OverflowError, OSError, ValueError):
        return "invalid"


def render_text(summary, errors, top):
    L = []
    L.append("Reports: %d from %s" % (summary["reports"], ", ".join(summary["reporters"]) or "-"))
    L.append("Domains: %s" % (", ".join(summary["domains"]) or "-"))
    L.append("Period:  %s to %s" % (summary["date_begin"] or "?", summary["date_end"] or "?"))
    L.append("Messages: %d   DMARC pass: %d (%.2f%%)   fail: %d" % (
        summary["total_messages"], summary["dmarc_pass"], summary["pass_rate"], summary["dmarc_fail"]))
    L.append("Aligned SPF: %.2f%%   Aligned DKIM: %.2f%%" % (summary["spf_aligned_rate"], summary["dkim_aligned_rate"]))
    L.append("Disposition: %s" % (", ".join("%s=%d" % kv for kv in summary["dispositions"].items()) or "-"))
    L.append("")
    L.append("Top sources by volume:")
    L.append("  %-40s %8s %8s %8s %8s  %s" % ("source ip", "msgs", "spf", "dkim", "fail", "disposition"))
    for s in summary["sources"][:top]:
        L.append("  %-40s %8d %8d %8d %8d  %s" % (
            s["ip"][:40], s["messages"], s["spf_aligned_pass"], s["dkim_aligned_pass"], s["dmarc_fail"],
            ",".join("%s=%d" % kv for kv in sorted(s["dispositions"].items()))))
    hidden = len(summary["sources"]) - top
    if hidden > 0:
        L.append("  ... %d more source(s); raise --top or use --json" % hidden)
    fails = summary["failing_sources"]
    L.append("")
    if fails:
        L.append("Failing sources (%d):" % len(fails))
        for s in sorted(fails, key=lambda s: (-s["dmarc_fail"], s["ip"]))[:top]:
            L.append("  %s  %d failing of %d  [%s]" % (s["ip"], s["dmarc_fail"], s["messages"], s["verdict"]))
            L.append("      %s" % s["hint"])
    else:
        L.append("No failing sources.")
    if summary["skipped_records"]:
        L.append("Skipped %d malformed record(s)." % summary["skipped_records"])
    for e in errors:
        L.append("error: %s" % e)
    return "\n".join(L)


def build_parser():
    p = argparse.ArgumentParser(
        prog="dmarc-report",
        description="Summarise DMARC aggregate reports (XML, .gz, .zip). Offline; DOCTYPE/ENTITY rejected; size capped.",
        epilog="Exit codes: 0 no failing mail, 1 some mail failed DMARC, 2 usage or input error.")
    p.add_argument("files", nargs="+", help="report files (several are combined)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--top", type=int, default=10, metavar="N", help="show the top N sources (default 10)")
    p.add_argument("--version", action="version", version="dmarc-report " + VERSION)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.top < 1:
        sys.stderr.write("dmarc-report: --top must be at least 1\n")
        return 2
    reports, errors = load_reports(args.files)
    if not reports:
        if args.json:
            print(json.dumps({"error": errors or ["no reports"], "reports": 0}))
        else:
            for e in errors:
                sys.stderr.write("dmarc-report: %s\n" % e)
        return 2
    summary = summarise(reports)
    if args.json:
        out = dict(summary)
        out["errors"] = errors
        out["sources"] = summary["sources"][:args.top]
        out["sources_total"] = len(summary["sources"])
        print(json.dumps(out, indent=2))
    else:
        print(render_text(summary, errors, args.top))
    return 1 if summary["dmarc_fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
