#!/usr/bin/env python3
"""sshscan - summarize failed SSH logins from an auth log.

Stdlib only. Reads a file (e.g. /var/log/auth.log) or stdin.
Shows which IPs failed most, which usernames they tried, and flags
IPs at or above a threshold (likely brute-force attempts).
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from "
    r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,}) port"
)


def analyze(lines):
    attempts = Counter()
    users = defaultdict(Counter)
    for line in lines:
        m = FAILED.search(line)
        if not m:
            continue
        user, ip = m.group(1), m.group(2)
        attempts[ip] += 1
        users[ip][user] += 1
    return attempts, users


def build_report(lines, threshold=10, top=10):
    attempts, users = analyze(lines)
    rows = []
    for ip, count in attempts.most_common(top):
        rows.append(
            {
                "ip": ip,
                "attempts": count,
                "flagged": count >= threshold,
                "top_users": [u for u, _ in users[ip].most_common(3)],
            }
        )
    return {"total_failed": sum(attempts.values()), "unique_ips": len(attempts), "rows": rows}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Summarize failed SSH logins.")
    ap.add_argument("logfile", nargs="?", help="auth log path (default: stdin)")
    ap.add_argument("--threshold", type=int, default=10, help="flag IPs with >= N attempts")
    ap.add_argument("--top", type=int, default=10, help="show top N IPs")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    if args.logfile:
        with open(args.logfile, errors="ignore") as f:
            report = build_report(f, args.threshold, args.top)
    else:
        report = build_report(sys.stdin, args.threshold, args.top)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Failed logins: {report['total_failed']} from {report['unique_ips']} IPs\n")
    print(f"{'IP':<40} {'ATTEMPTS':>8}  FLAG  USERS TRIED")
    for r in report["rows"]:
        flag = "!!" if r["flagged"] else ""
        print(f"{r['ip']:<40} {r['attempts']:>8}  {flag:<4}  {', '.join(r['top_users'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
