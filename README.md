# authlog-hunter

A small Python tool that reads Linux SSH auth logs and flags suspicious activity. Built as a blue-team and forensics practice project.

## What it finds

- Failed SSH logins and the usernames attackers try
- Top attacking IP addresses
- Brute-force sources (many failures from one IP)
- **Rapid bursts:** many failures from one IP within a short time window, the signature of automated tools like Hydra
- **Possible compromises:** a successful login from an IP that failed first
- **MITRE ATT&CK mapping:** each finding is tagged with a technique ID and a severity
- **GeoIP (optional):** country, city and ISP for each attacking IP

## MITRE ATT&CK coverage

| Technique | Name | Triggered when |
|-----------|------|----------------|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | One IP makes many attempts against 1–2 usernames |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | One IP makes attempts across 3+ usernames |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | A login succeeds from an IP that had failed attempts |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | Remote Services: SSH | Same as above: an attacker may have SSH access |

Brute-force findings are **medium** severity. They are raised to **high** when the attempts arrive in a rapid burst. Slow, spread-out attempts stay medium, and the tool still catches them through the total failure count.

## Usage

```bash
# Debian/Ubuntu
sudo python3 authlog_hunter.py /var/log/auth.log

# RHEL/Fedora
sudo python3 authlog_hunter.py /var/log/secure

# systemd journal
journalctl -u ssh --no-pager | python3 authlog_hunter.py -

# Custom thresholds plus exports
python3 authlog_hunter.py auth.log --threshold 10 --json report.json --csv events.csv

# Burst = 20+ failures within 5 minutes, with GeoIP lookup
python3 authlog_hunter.py auth.log --window 5 --burst 20 --geoip
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--threshold N` | 5 | Total failures from one IP that count as brute force |
| `--window MIN` | 1 | Time window in minutes for burst detection |
| `--burst N` | 5 | Failures inside the window that count as a burst |
| `--geoip` | off | Look up the location and ISP of attacking IPs |
| `--json FILE` | | Save the full report, including MITRE findings, as JSON |
| `--csv FILE` | | Save every parsed event as CSV |

Try it right away with the included sample:

```bash
python3 authlog_hunter.py sample_auth.log
```

No third-party packages are needed. It runs on Python 3.8+.

### About GeoIP

`--geoip` uses the free [ip-api.com](https://ip-api.com) batch API, so no API key is needed. It is off by default because it **sends the IP addresses to a third-party service**. Private and reserved addresses, like `192.168.x.x`, are never sent. If the lookup fails, the report still runs and marks the locations as Unknown.

## Example output

```
Rapid bursts (>= 5 failures within 1 min):
  203.0.113.45         6 failures  Dec 07 01:10:01 -> Dec 07 01:10:15
  192.0.2.99           6 failures  Dec 07 01:25:10 -> Dec 07 01:25:15

[!] Possible compromises (success after failures):
  Dec  7 01:12:41  user=jdoe  ip=198.51.100.7  method=password

MITRE ATT&CK mapping:
  [HIGH  ] T1110.003  Brute Force: Password Spraying
           ip=203.0.113.45  6 failures across 5 usernames; burst of 6 starting Dec 07 01:10:01
  [HIGH  ] T1110.001  Brute Force: Password Guessing
           ip=192.0.2.99  6 failures against root; burst of 6 starting Dec 07 01:25:10
  [HIGH  ] T1078      Valid Accounts
           ip=198.51.100.7  jdoe logged in via password at Dec  7 01:12:41 after failed attempts
  [HIGH  ] T1021.004  Remote Services: SSH
           ip=198.51.100.7  jdoe logged in via password at Dec  7 01:12:41 after failed attempts
  [MEDIUM] T1110.001  Brute Force: Password Guessing
           ip=198.51.100.200  6 failures against root

  Techniques observed: T1021.004, T1078, T1110.001, T1110.003
```

The sample log uses reserved documentation IP ranges (RFC 5737), so GeoIP reports them as Private/reserved.

## Roadmap

- [x] Map findings to MITRE ATT&CK (T1110 Brute Force, T1078 Valid Accounts)
- [x] Time-window detection (X failures in Y minutes)
- [x] GeoIP lookup for attacking IPs
- [ ] Auto-generate fail2ban or iptables block rules
- [ ] Detect activity after a suspicious login (sudo use, new users, cron changes)
- [ ] HTML report with charts

## Disclaimer

Only analyze logs from systems you own or are authorized to examine.
