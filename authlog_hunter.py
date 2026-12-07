#!/usr/bin/env python3
"""
authlog_hunter.py - Parse Linux SSH auth logs and flag suspicious activity.

Finds:
  - Failed password attempts and invalid usernames
  - Top attacking IPs and most-targeted usernames
  - Brute-force sources (many failures from one IP)
  - Possible compromises: a successful login from an IP that failed first
  - Maps findings to MITRE ATT&CK (T1110.001, T1110.003, T1078, T1021.004)
  - Rapid bursts: many failures from one IP inside a short time window
  - Optional GeoIP lookup (country, city, ISP) for attacking IPs

Usage:
  python3 authlog_hunter.py /var/log/auth.log
  journalctl -u ssh --no-pager | python3 authlog_hunter.py -
  python3 authlog_hunter.py auth.log --threshold 10 --json report.json --csv events.csv
  python3 authlog_hunter.py auth.log --window 5 --burst 20 --geoip

Standard library only. Works with /var/log/auth.log (Debian/Ubuntu),
/var/log/secure (RHEL/Fedora), and journalctl output.
"""

import argparse
import csv
import ipaddress
import json
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta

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


def parse_ts(ts, year=None):
    """Turn a log timestamp into a datetime, or None if it can't be read.

    Classic syslog lines have no year, so the current year is assumed.
    """
    if not ts:
        return None
    try:
        if ts[0].isdigit():  # ISO style from journalctl -o short-iso
            return datetime.fromisoformat(ts).replace(tzinfo=None)
        year = year or datetime.now().year
        return datetime.strptime(f"{year} {' '.join(ts.split())}",
                                 "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def find_bursts(events, window_minutes, burst_count):
    """Find IPs with at least burst_count failures inside any time window.

    Returns {ip: {"peak": n, "start": time, "end": time}} using a
    sliding window over each IP's sorted failure times.
    """
    times_by_ip = defaultdict(list)
    for e in events:
        if e["type"] == "failed":
            t = parse_ts(e["time"])
            if t:
                times_by_ip[e["ip"]].append(t)

    window = timedelta(minutes=window_minutes)
    bursts = {}
    for ip, times in times_by_ip.items():
        times.sort()
        start = 0
        best = (0, None, None)
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            count = end - start + 1
            if count > best[0]:
                best = (count, times[start], times[end])
        if best[0] >= burst_count:
            bursts[ip] = {"peak": best[0],
                          "start": best[1].strftime("%b %d %H:%M:%S"),
                          "end": best[2].strftime("%b %d %H:%M:%S")}
    return bursts


def geoip_lookup(ips):
    """Look up country/city/ISP for public IPs using the free ip-api.com
    batch endpoint (no API key). Private and reserved IPs are skipped.

    Note: this sends the IPs to a third-party service.
    """
    results = {}
    public = []
    for ip in ips:
        try:
            if ipaddress.ip_address(ip).is_global:
                public.append(ip)
            else:
                results[ip] = {"country": "Private/reserved", "city": "", "isp": ""}
        except ValueError:
            results[ip] = {"country": "Invalid IP", "city": "", "isp": ""}

    for i in range(0, len(public), 100):  # API allows 100 IPs per request
        chunk = public[i:i + 100]
        body = json.dumps([{"query": ip, "fields": "status,country,city,isp,query"}
                           for ip in chunk]).encode()
        req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                for row in json.load(resp):
                    if row.get("status") == "success":
                        results[row["query"]] = {"country": row.get("country", ""),
                                                 "city": row.get("city", ""),
                                                 "isp": row.get("isp", "")}
        except Exception as exc:  # network down, rate limited, etc.
            print(f"GeoIP lookup failed: {exc}", file=sys.stderr)
            break

    for ip in ips:
        results.setdefault(ip, {"country": "Unknown", "city": "", "isp": ""})
    return results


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


def map_to_mitre(brute_force, users_per_ip, suspicious, bursts):
    """Turn raw findings into MITRE ATT&CK-tagged findings."""
    findings = []

    # A fast burst counts as brute force even if the total is under threshold
    flagged = dict(brute_force)
    for ip, b in bursts.items():
        flagged.setdefault(ip, b["peak"])

    for ip, failures in flagged.items():
        users = users_per_ip.get(ip, set())
        if len(users) >= SPRAY_USER_COUNT:
            tid = "T1110.003"
            detail = f"{failures} failures across {len(users)} usernames"
        else:
            tid = "T1110.001"
            detail = f"{failures} failures against {', '.join(sorted(users))}"
        severity = "medium"
        if ip in bursts:  # automated tools fire fast; escalate
            severity = "high"
            detail += f"; burst of {bursts[ip]['peak']} starting {bursts[ip]['start']}"
        findings.append({"technique": tid, "name": MITRE[tid][0],
                         "url": MITRE[tid][1], "ip": ip,
                         "severity": severity, "detail": detail})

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


def analyze(events, threshold, window_minutes=1, burst_count=5):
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
    bursts = find_bursts(events, window_minutes, burst_count)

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
        "bursts": bursts,
        "mitre_findings": map_to_mitre(brute_force, users_per_ip, suspicious, bursts),
    }


def print_report(r, args):
    line = "-" * 50
    geo = r.get("geoip", {})
    print(f"\n{line}\n  AUTH LOG HUNTER REPORT\n{line}")
    print(f"Failed attempts:       {r['total_failures']}")
    print(f"Unique attacking IPs:  {r['unique_attacking_ips']}")
    print(f"Successful logins:     {len(r['successful_logins'])}")

    print(f"\nTop attacking IPs:")
    for ip, n in r["top_ips"]:
        where = ""
        if ip in geo:
            g = geo[ip]
            where = ", ".join(x for x in (g["city"], g["country"]) if x)
            if g["isp"]:
                where += f" ({g['isp']})"
        print(f"  {ip:<20} {n:>5}  {where}")

    print(f"\nMost targeted usernames:")
    for user, n in r["top_usernames"]:
        print(f"  {user:<40} {n}")

    print(f"\nBrute-force sources (>= {args.threshold} failures):")
    if not r["brute_force_ips"]:
        print("  none")
    for ip, n in r["brute_force_ips"]:
        users = r["usernames_per_ip"].get(ip, [])
        print(f"  {ip:<40} {n} failures, {len(users)} usernames tried")

    print(f"\nRapid bursts (>= {args.burst} failures within {args.window} min):")
    if not r["bursts"]:
        print("  none")
    for ip, b in sorted(r["bursts"].items(), key=lambda x: -x[1]["peak"]):
        print(f"  {ip:<20} {b['peak']} failures  {b['start']} -> {b['end']}")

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
    ap.add_argument("--window", type=float, default=1,
                    help="time window in minutes for burst detection (default 1)")
    ap.add_argument("--burst", type=int, default=5,
                    help="failures inside the window that count as a burst (default 5)")
    ap.add_argument("--geoip", action="store_true",
                    help="look up location/ISP of attacking IPs via ip-api.com "
                         "(sends IPs to a third party)")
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
    report = analyze(events, args.threshold, args.window, args.burst)
    if args.geoip:
        ips = [ip for ip, _ in report["top_ips"]]
        ips += [f["ip"] for f in report["mitre_findings"] if f["ip"] not in ips]
        report["geoip"] = geoip_lookup(ips)
        for f in report["mitre_findings"]:
            f["geo"] = report["geoip"].get(f["ip"])
    print_report(report, args)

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
