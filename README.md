# authlog-hunter

A small Python tool that reads Linux SSH auth logs and flags suspicious activity. Built as a blue-team and forensics practice project.

## What it finds

- Failed SSH logins and the usernames attackers try
- Top attacking IP addresses
- Brute-force sources (many failures from one IP)
- **Possible compromises:** a successful login from an IP that failed first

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
Brute-force sources (>= 5 failures):
  203.0.113.45      6 failures, 5 usernames tried

[!] Possible compromises (success after failures):
  Dec  7 01:12:41  user=jdoe  ip=198.51.100.7  method=password
```

## Roadmap

- [ ] GeoIP lookup for attacking IPs
- [ ] Map findings to MITRE ATT&CK (T1110 Brute Force, T1078 Valid Accounts)
- [ ] Time-window detection (X failures in Y minutes)
- [ ] Auto-generate fail2ban or iptables block rules

## Disclaimer

Only analyze logs from systems you own or are authorized to examine.
