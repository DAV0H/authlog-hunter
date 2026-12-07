# authlog-hunter

A small Python tool that reads Linux SSH auth logs and flags suspicious activity. Built as a blue-team and forensics practice project.

## What it finds

- Failed SSH logins and the usernames attackers try
- Top attacking IP addresses
- Brute-force sources (many failures from one IP)
- **Possible compromises:** a successful login from an IP that failed first
- **MITRE ATT&CK mapping:** each finding is tagged with a technique ID and a severity

## MITRE ATT&CK coverage

| Technique | Name | Triggered when |
|-----------|------|----------------|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | One IP makes many attempts against 1–2 usernames |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | One IP makes attempts across 3+ usernames |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | A login succeeds from an IP that had failed attempts |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | Remote Services: SSH | Same as above: an attacker may have SSH access |

## Usage

```bash
# Debian/Ubuntu
sudo python3 authlog_hunter.py /var/log/auth.log

# RHEL/Fedora
sudo python3 authlog_hunter.py /var/log/secure

# systemd journal
journalctl -u ssh --no-pager | python3 authlog_hunter.py -

# Custom threshold plus exports
python3 authlog_hunter.py auth.log --threshold 10 --json report.json --csv events.csv
```

Try it right away with the included sample:

```bash
python3 authlog_hunter.py sample_auth.log
```

No third-party packages are needed. It runs on Python 3.8+.

## Example output

```
[!] Possible compromises (success after failures):
  Dec  7 01:12:41  user=jdoe  ip=198.51.100.7  method=password

MITRE ATT&CK mapping:
  [HIGH  ] T1078      Valid Accounts
           ip=198.51.100.7  jdoe logged in via password at Dec  7 01:12:41 after failed attempts
  [HIGH  ] T1021.004  Remote Services: SSH
           ip=198.51.100.7  jdoe logged in via password at Dec  7 01:12:41 after failed attempts
  [MEDIUM] T1110.003  Brute Force: Password Spraying
           ip=203.0.113.45  6 failures across 5 usernames
  [MEDIUM] T1110.001  Brute Force: Password Guessing
           ip=192.0.2.99  6 failures against root

  Techniques observed: T1021.004, T1078, T1110.001, T1110.003
```

## Roadmap

- [ ] GeoIP lookup for attacking IPs
- [x] Map findings to MITRE ATT&CK (T1110 Brute Force, T1078 Valid Accounts)
- [ ] Time-window detection (X failures in Y minutes)
- [ ] Auto-generate fail2ban or iptables block rules

## Disclaimer

Only analyze logs from systems you own or are authorized to examine.
