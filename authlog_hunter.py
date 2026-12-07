#!/usr/bin/env python3
"""
authlog_hunter.py - Parse Linux SSH auth logs and flag suspicious activity.

Finds:
  - Failed password attempts and invalid usernames
  - Top attacking IPs and most-targeted usernames
  - Brute-force sources (many failures from one IP)
  - Possible compromises: a successful login from an IP that failed first
  - Maps findings to MITRE ATT&CK (T1110.001, T1110.003, T1078, T1021.004)

Usage:
  python3 authlog_hunter.py /var/log/auth.log
  journalctl -u ssh --no-pager | python3 authlog_hunter.py -
  python3 authlog_hunter.py auth.log --threshold 10 --json report.json --csv events.csv

Standard library only. Works with /var/log/auth.log (Debian/Ubuntu),
/var/log/secure (RHEL/Fedora), and journalctl output.
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict

# Regexes for the sshd lines we care about
PATTERNS = {
    "failed": re.compile(
        r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
        r"from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
    ),
    "invalid_user": re.compile(
        r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)"
    ),
    "accepted": re.compile(
        r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) "
        r"for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
    ),
}

# Timestamp at the start of a syslog line, e.g. "Dec  7 01:37:12"
# or ISO style "2026-12-07T01:37:12.123456-06:00"
TS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.+-]+)"
)


def parse_lines(lines):
    """Yield one event dict per interesting log line."""
    for line in lines:
        ts_match = TS_RE.match(line)
        ts = ts_match.group("ts") if ts_match else ""
        for event_type, pattern in PATTERNS.items():
            m = pattern.search(line)
            if m:
                event = {"time": ts, "type": event_type}
                event.update(m.groupdict())
                yield event
                break


# MITRE ATT&CK techniques this tool can detect
MITRE = {
    "T1110.001": ("Brute Force: Password Guessing",
                  "https://attack.mitre.org/techniques/T1110/001/"),
    "T1110.003": ("Brute Force: Password Spraying",
                  "https://attack.mitre.org/techniques/T1110/003/"),
    "T1078": ("Valid Accounts",
              "https://attack.mitre.org/techniques/T1078/"),
    "T1021.004": ("Remote Services: SSH",
                  "https://attack.mitre.org/techniques/T1021/004/"),
}

# An IP that tries at least this many different usernames looks like spraying
SPRAY_USER_COUNT = 3


def map_to_mitre(brute_force, users_per_ip, suspicious):
    """Turn raw findings into MITRE ATT&CK-tagged findings."""
    findings = []

    for ip, failures in brute_force.items():
        users = users_per_ip.get(ip, set())
        if len(users) >= SPRAY_USER_COUNT:
            tid = "T1110.003"
            detail = f"{failures} failures across {len(users)} usernames"
        else:
            tid = "T1110.001"
            detail = f"{failures} failures against {', '.join(sorted(users))}"
        findings.append({"technique": tid, "name": MITRE[tid][0],
                         "url": MITRE[tid][1], "ip": ip,
                         "severity": "medium", "detail": detail})

    for e in suspicious:
        for tid in ("T1078", "T1021.004"):
            findings.append({
                "technique": tid, "name": MITRE[tid][0], "url": MITRE[tid][1],
                "ip": e["ip"], "severity": "high",
                "detail": f"{e['user']} logged in via {e['method']} at "
                          f"{e['time']} after failed attempts",
            })

    # High severity first
    findings.sort(key=lambda f: f["severity"] != "high")
    return findings


def analyze(events, threshold):
    failed_by_ip = Counter()
    users_tried = Counter()
    accepted = []
    ips_that_failed = set()
    users_per_ip = defaultdict(set)

    for e in events:
        # "Invalid user" lines are usually followed by a "Failed password"
        # line for the same attempt, so only count the "failed" lines.
        if e["type"] == "failed":
            failed_by_ip[e["ip"]] += 1
            users_tried[e["user"] or "(blank)"] += 1
            ips_that_failed.add(e["ip"])
            users_per_ip[e["ip"]].add(e["user"])
        elif e["type"] == "accepted":
            accepted.append(e)

    brute_force = {ip: n for ip, n in failed_by_ip.items() if n >= threshold}
    # Successful login from an IP that had failures = worth a closer look
    suspicious = [a for a in accepted if a["ip"] in ips_that_failed]

    return {
        "total_failures": sum(failed_by_ip.values()),
        "unique_attacking_ips": len(failed_by_ip),
        "top_ips": failed_by_ip.most_common(10),
        "top_usernames": users_tried.most_common(10),
        "brute_force_ips": sorted(brute_force.items(), key=lambda x: -x[1]),
        "usernames_per_ip": {ip: sorted(u) for ip, u in users_per_ip.items()
                             if ip in brute_force},
        "successful_logins": accepted,
        "possible_compromises": suspicious,
        "mitre_findings": map_to_mitre(brute_force, users_per_ip, suspicious),
    }


def print_report(r, threshold):
    line = "-" * 50
    print(f"\n{line}\n  AUTH LOG HUNTER REPORT\n{line}")
    print(f"Failed attempts:       {r['total_failures']}")
    print(f"Unique attacking IPs:  {r['unique_attacking_ips']}")
    print(f"Successful logins:     {len(r['successful_logins'])}")

    print(f"\nTop attacking IPs:")
    for ip, n in r["top_ips"]:
        print(f"  {ip:<40} {n}")

    print(f"\nMost targeted usernames:")
    for user, n in r["top_usernames"]:
        print(f"  {user:<40} {n}")

    print(f"\nBrute-force sources (>= {threshold} failures):")
    if not r["brute_force_ips"]:
        print("  none")
    for ip, n in r["brute_force_ips"]:
        users = r["usernames_per_ip"].get(ip, [])
        print(f"  {ip:<40} {n} failures, {len(users)} usernames tried")

    print(f"\n[!] Possible compromises (success after failures):")
    if not r["possible_compromises"]:
        print("  none")
    for e in r["possible_compromises"]:
        print(f"  {e['time']}  user={e['user']}  ip={e['ip']}  method={e['method']}")

    print(f"\nMITRE ATT&CK mapping:")
    if not r["mitre_findings"]:
        print("  no techniques detected")
    for f in r["mitre_findings"]:
        print(f"  [{f['severity'].upper():<6}] {f['technique']:<10} {f['name']}")
        print(f"           ip={f['ip']}  {f['detail']}")
    techniques = sorted({f["technique"] for f in r["mitre_findings"]})
    if techniques:
        print(f"\n  Techniques observed: {', '.join(techniques)}")
    print(line)


def main():
    ap = argparse.ArgumentParser(description="Hunt for SSH attacks in Linux auth logs.")
    ap.add_argument("logfile", help="path to auth.log / secure, or - for stdin")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failures from one IP to count as brute force (default 5)")
    ap.add_argument("--json", metavar="FILE", help="write full report as JSON")
    ap.add_argument("--csv", metavar="FILE", help="write every parsed event as CSV")
    args = ap.parse_args()

    try:
        if args.logfile == "-":
            lines = sys.stdin.readlines()
        else:
            with open(args.logfile, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
    except PermissionError:
        sys.exit(f"Permission denied: {args.logfile} (try sudo)")
    except FileNotFoundError:
        sys.exit(f"File not found: {args.logfile}")

    events = list(parse_lines(lines))
    report = analyze(events, args.threshold)
    print_report(report, args.threshold)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"JSON report saved to {args.json}")

    if args.csv:
        fields = ["time", "type", "user", "ip", "port", "method"]
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(events)
        print(f"Events saved to {args.csv}")


if __name__ == "__main__":
    main()
