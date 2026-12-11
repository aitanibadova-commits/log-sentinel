"""Turn raw log lines into events.

Two formats are supported:

* sshd lines from ``/var/log/auth.log`` / ``/var/log/secure`` (syslog prefix,
  both the classic ``Dec 11 10:22:01`` and RFC 3339 timestamps)
* nginx / apache *combined* access log
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from datetime import datetime

from .models import Event, SSHEvent, WebEvent

# --- SSH -------------------------------------------------------------------

_SYSLOG_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

_SSH_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("failed", re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")),
    ("accepted", re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")),
    ("disconnect", re.compile(r"Disconnected from (?:authenticating |invalid )?user (?P<user>\S*) (?P<ip>[\d.:a-fA-F]+)")),
]


def _parse_syslog_time(ts: str, year: int) -> datetime:
    if ts[0].isdigit():
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse_ssh_line(line: str, year: int | None = None) -> SSHEvent | None:
    line = line.rstrip("\n")
    m = _SYSLOG_CLASSIC.match(line) or _SYSLOG_ISO.match(line)
    if not m:
        return None
    msg = m["msg"]
    for kind, pattern in _SSH_PATTERNS:
        hit = pattern.search(msg)
        if hit:
            parts = hit.groupdict()
            return SSHEvent(
                time=_parse_syslog_time(m["ts"], year or datetime.now().year),
                host=m["host"],
                kind=kind,
                ip=parts["ip"],
                user=parts.get("user") or "",
                method=parts.get("method") or "",
                raw=line,
            )
    return None


# --- Web -------------------------------------------------------------------

_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+|-) ?(?P<path>[^"]*?)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_web_line(line: str) -> WebEvent | None:
    line = line.rstrip("\n")
    m = _COMBINED.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None
    return WebEvent(
        time=ts,
        ip=m["ip"],
        method=m["method"],
        path=m["path"] or "/",
        status=int(m["status"]),
        size=0 if m["size"] == "-" else int(m["size"]),
        referrer=m["ref"] or "",
        user_agent=m["ua"] or "",
        raw=line,
    )


# --- Detection of the format ---------------------------------------------------

def sniff_format(sample: Iterable[str]) -> str | None:
    """Look at the first lines and guess "ssh" or "web"."""
    ssh = web = 0
    for line in sample:
        if parse_web_line(line):
            web += 1
        elif _SYSLOG_CLASSIC.match(line) or _SYSLOG_ISO.match(line):
            ssh += 1
    if not ssh and not web:
        return None
    return "web" if web >= ssh else "ssh"


def parse_lines(lines: Iterable[str], fmt: str, year: int | None = None) -> Iterator[Event]:
    parse = parse_web_line if fmt == "web" else (lambda l: parse_ssh_line(l, year))
    for line in lines:
        event = parse(line)
        if event is not None:
            yield event
