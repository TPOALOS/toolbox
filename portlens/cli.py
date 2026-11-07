"""Command line interface."""
import argparse
import json
import sys
import time

from . import __version__, diff, findings, output, ports as ports_mod, scanner, targets as targets_mod

PUBLIC_HOST_LIMIT = 256
POLICY_EXAMPLE = {
    "rules": [
        {"targets": ["192.168.1.0/24"], "allow": [22, 80, 443]},
        {"targets": ["192.168.1.10"], "allow": [22, 3306]},
        {"targets": ["nas.lan"], "allow": [22, 445]},
    ],
    "default_allow": [],
    "deny": [23, 2375, 6379],
    "require": [22],
}


def build_parser():
    ap = argparse.ArgumentParser(prog="portlens", description="Defensive attack-surface scanner: find what YOUR hosts expose.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="scan hosts you own or administer")
    p.add_argument("targets", nargs="*", help="IP, hostname, CIDR (192.168.1.0/24), range (192.168.1.10-20)")
    p.add_argument("-iL", "--target-file", help="read targets from a file (one per line, # comments)")
    p.add_argument("-p", "--ports", help="ports: 22,80,8000-8100, 'top100', or '-' for all (default: top100)")
    p.add_argument("--top", type=int, help="scan the N most common ports")
    p.add_argument("--timeout", type=float, default=1.0, help="seconds to wait per connection (default 1.0)")
    p.add_argument("--retries", type=int, default=1, help="retries for silent ports (default 1)")
    p.add_argument("--rate", type=int, default=300, help="max connection attempts per second (default 300, max %d)" % scanner.MAX_RATE)
    p.add_argument("--concurrency", type=int, default=128, help="parallel connections (default 128, max %d)" % scanner.MAX_CONCURRENCY)
    p.add_argument("--max-hosts", type=int, default=1024)
    p.add_argument("--no-probes", action="store_true", help="only test ports; skip banner, HTTP and TLS probes")
    p.add_argument("--skip-discovery", action="store_true", help="treat all hosts as up (slower on empty ranges)")
    p.add_argument("--no-risk-rules", action="store_true", help="do not apply the built-in exposure rules")
    p.add_argument("--risk-loopback", action="store_true", help="also apply exposure rules to 127.0.0.0/8 / ::1")
    p.add_argument("--policy", help="JSON allow/deny policy (see `portlens policy-example`)")
    p.add_argument("--format", choices=("text", "json", "csv"), default="text")
    p.add_argument("--save", help="also write the full JSON result to this file (for `portlens diff`)")
    p.add_argument("--allow-public", action="store_true", help="permit non-private targets (needs --i-am-authorized)")
    p.add_argument("--i-am-authorized", action="store_true", help="confirm you own the targets or have written permission to test them")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")

    p = sub.add_parser("diff", help="compare two saved scans (attack-surface drift)")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--format", choices=("text", "json"), default="text")

    p = sub.add_parser("ports", help="list the most common ports with service names")
    p.add_argument("--top", type=int, default=30)
    sub.add_parser("policy-example", help="print an example policy file")
    return ap


def read_target_file(path):
    with open(path, encoding="utf-8") as fh:
        return [ln.split("#")[0].strip() for ln in fh if ln.split("#")[0].strip()]


def enforce_scope(tgts, args):
    """Refuse non-private targets unless the operator explicitly confirms authorization."""
    outside = targets_mod.scope_violations(tgts)
    if not outside:
        return
    if not (args.allow_public and args.i_am_authorized):
        raise targets_mod.TargetError(
            "refusing to scan %d non-private address(es) (e.g. %s). portlens is for networks you own or administer. "
            "If you are authorized to test them, add both --allow-public and --i-am-authorized." % (len(outside), ", ".join(outside[:3])))
    if len(tgts) > PUBLIC_HOST_LIMIT:
        raise targets_mod.TargetError("scans that include public addresses are limited to %d hosts" % PUBLIC_HOST_LIMIT)
    sys.stderr.write("portlens: scanning non-private addresses; you confirmed you are authorized to test them.\n")


def run_scan(args, out):
    specs = list(args.targets)
    if args.target_file:
        specs += read_target_file(args.target_file)
    tgts = targets_mod.parse_targets(specs, args.max_hosts)
    enforce_scope(tgts, args)
    if args.top and args.ports:
        raise ValueError("use either -p or --top, not both")
    port_list = ports_mod.top_ports(args.top) if args.top else ports_mod.parse_ports(args.ports or "top100")
    opts = scanner.Options(timeout=args.timeout, retries=args.retries, concurrency=args.concurrency, rate=args.rate,
                           probes=not args.no_probes, discovery=not args.skip_discovery)
    policy = None
    if args.policy:
        with open(args.policy, encoding="utf-8") as fh:
            policy = findings.load_policy(fh.read())
    if not args.quiet:
        sys.stderr.write("portlens: scanning %d host(s) x %d port(s) at up to %d connections/s\n" % (len(tgts), len(port_list), opts.rate))
    started = time.time()
    results = scanner.scan(tgts, port_list, opts)
    host_dicts = [r.to_dict() for r in results]
    found = []
    if not args.no_risk_rules:
        found += findings.risk_findings(host_dicts, include_loopback=args.risk_loopback)
    if policy:
        found += findings.policy_findings(host_dicts, policy)
    found = findings.sort_findings(found)
    meta = {"started": output.iso(started), "finished": output.iso(time.time()), "duration_s": round(time.time() - started, 2),
            "hosts": len(tgts), "ports": len(port_list), "targets": specs}
    report = output.build_report(results, found, meta)
    out.write({"text": output.render_text, "json": output.render_json, "csv": output.render_csv}[args.format](report) + "\n")
    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            fh.write(output.render_json(report))
    return 1 if any(f.severity in ("HIGH", "MEDIUM") for f in found) else 0


def load_scan(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "hosts" not in data:
        raise ValueError("%s is not a portlens scan result" % path)
    return data


def run(argv=None, out=None):
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        if not args.targets and not args.target_file:
            raise ValueError("give at least one target (or -iL FILE)")
        return run_scan(args, out)
    if args.cmd == "diff":
        d = diff.diff_results(load_scan(args.old), load_scan(args.new))
        out.write((json.dumps(d, indent=2) if args.format == "json" else diff.render_diff(d)) + "\n")
        return 1 if diff.has_exposure_growth(d) else 0
    if args.cmd == "ports":
        for p in ports_mod.top_ports(args.top):
            out.write("%-6d %s\n" % (p, ports_mod.service_name(p)))
        return 0
    if args.cmd == "policy-example":
        out.write(json.dumps(POLICY_EXAMPLE, indent=2) + "\n")
        return 0
    return 0


def main(argv=None, out=None):
    try:
        return run(argv, out)
    except (OSError, ValueError, targets_mod.TargetError, ports_mod.PortError, findings.PolicyError, json.JSONDecodeError) as exc:
        sys.stderr.write("portlens: error: %s\n" % exc)
        return 2
