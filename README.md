# 🛡 log-sentinel

**Detect brute force, password spraying, web scans and injection attacks in your server logs.**
One command, no agents, no database, zero dependencies.

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Tests](https://github.com/aitanibadova-commits/log-sentinel/actions/workflows/ci.yml/badge.svg)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

```text
$ sentinel analyze /var/log/auth.log /var/log/nginx/access.log

CRITICAL 192.0.2.77       ssh-compromise       login as 'admin' succeeded after 9 failures  (x1)
CRITICAL 192.0.2.150      web-attack           sql injection attempt  (x3)
CRITICAL 203.0.113.9      web-attack           log4shell attempt  (x1)
HIGH     203.0.113.66     ssh-bruteforce       173 failed SSH logins within 300s  (x166)
MEDIUM   203.0.113.66     ssh-password-spray   12 different usernames tried  (x164)
MEDIUM   203.0.113.200    web-scanner          scanner user agent: gobuster  (x27)
...
```

<p align="center"><img src="docs/report.png" width="780" alt="HTML report"></p>

## What it detects

| Rule | Source | Severity | Logic |
|---|---|---|---|
| `ssh-bruteforce` | auth.log | medium → high | ≥ 8 failed logins from one IP in a 5-minute sliding window |
| `ssh-password-spray` | auth.log | medium | one IP tries ≥ 5 different usernames |
| `ssh-compromise` | auth.log | **critical** | successful login from an IP that had ≥ 5 failures before |
| `web-attack` | access.log | low → critical | SQLi, XSS, path traversal, command injection, Log4Shell, `.env`/`.git` probes, admin panels. Payloads are URL-decoded twice before matching. A hit answered with `2xx/3xx` is escalated to critical |
| `web-scanner` | access.log | medium | bursts of 404s, or tools like sqlmap, nikto, nuclei, gobuster, ffuf |
| `web-rate` | access.log | medium → high | requests per minute above the limit |

Thresholds live in a TOML file, see [`sentinel.example.toml`](sentinel.example.toml).

## Install

```bash
pip install git+https://github.com/aitanibadova-commits/log-sentinel
```

## Usage

```bash
# one-off analysis, formats are auto-detected, .gz rotated logs work too
sentinel analyze /var/log/auth.log* /var/log/nginx/access.log*

# reports
sentinel analyze access.log -f html -o report.html
sentinel analyze auth.log -f json | jq '.findings[] | select(.severity=="critical")'

# only what matters
sentinel analyze auth.log --min-severity high

# live mode: follows the file like `tail -F`, survives logrotate
sudo sentinel watch /var/log/auth.log
```

The exit code is `1` when anything **high** or **critical** was found, so it plugs into cron or CI:

```bash
sentinel analyze /var/log/nginx/access.log -f html -o /srv/reports/today.html || notify-send "log-sentinel: attack detected"
```

## Try it without a server

```bash
python samples/generate.py          # realistic logs with attacks mixed into normal traffic
sentinel analyze samples/*.log --year 2026 -f html -o report.html
```

The generator only uses documentation IP ranges (RFC 5737).

## How it works

```mermaid
flowchart LR
    A[log files<br/>.log / .gz] --> B[format sniffing]
    B --> C1[SSH parser]
    B --> C2[combined log parser]
    C1 --> D[Engine]
    C2 --> D
    D --> E1[SSHBruteForce]
    D --> E2[SSHPasswordSpray]
    D --> E3[SSHSuccessAfterFailures]
    D --> E4[WebAttackSignatures]
    D --> E5[WebScanner]
    D --> E6[WebRateSpike]
    E1 & E2 & E3 & E4 & E5 & E6 --> F[findings<br/>deduplicated per IP + rule]
    F --> G1[terminal]
    F --> G2[JSON]
    F --> G3[HTML report]
```

- Lines are streamed, never loaded whole: a multi-gigabyte log uses a few MB of RAM.
- Each detector keeps only the state it needs (sliding windows in `deque`s, per-IP counters),
  so the same classes power both `analyze` and real-time `watch`.
- Findings are deduplicated by `(rule, IP, …)`; repeated hits increase the counter and keep up to
  5 raw lines as evidence.

```
sentinel/
  parsers.py     sshd + combined log parsing, format sniffing
  detectors.py   detection rules
  engine.py      runs detectors, ranks offenders
  report.py      text / JSON / HTML output
  config.py      TOML thresholds
  cli.py         analyze & watch commands
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov=sentinel
```

## Roadmap

- [ ] GeoIP enrichment (MaxMind GeoLite2)
- [ ] Export block lists for `fail2ban` / `nftables`
- [ ] Windows Event Log (4625) parser

## License

MIT
