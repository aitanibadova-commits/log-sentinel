"""Detection rules.

Each detector is fed events one by one (``feed``) and returns its findings at
the end (``findings``). Detectors keep only the state they need, so the same
objects work for a one-off file analysis and for ``watch`` mode.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .config import Config
from .models import Event, Finding, Severity, SSHEvent, WebEvent


class Detector:
    rule = "base"

    def __init__(self, config: Config):
        self.config = config
        self._findings: dict[tuple, Finding] = {}

    def feed(self, event: Event) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def findings(self) -> list[Finding]:
        return list(self._findings.values())

    def _record(self, key: tuple, event: Event, severity: Severity, summary: str, **details) -> Finding:
        """Create a finding or update the existing one with the same key."""
        f = self._findings.get(key)
        if f is None:
            f = Finding(self.rule, severity, event.ip, summary, event.time, event.time, 0, details=details)
            self._findings[key] = f
        f.count += 1
        f.last_seen = max(f.last_seen, event.time)
        f.first_seen = min(f.first_seen, event.time)
        if severity >= f.severity:
            f.severity, f.summary = severity, summary
        f.details.update(details)
        f.add_evidence(event.raw)
        return f


# --- SSH ---------------------------------------------------------------------

class SSHBruteForce(Detector):
    """Many failed logins from one IP inside a sliding window."""

    rule = "ssh-bruteforce"

    def __init__(self, config: Config):
        super().__init__(config)
        self._recent: dict[str, deque[datetime]] = defaultdict(deque)
        self._window = timedelta(seconds=config.bruteforce_window)

    def feed(self, event: Event) -> None:
        if not isinstance(event, SSHEvent) or event.kind not in ("failed", "invalid_user"):
            return
        q = self._recent[event.ip]
        q.append(event.time)
        while q and event.time - q[0] > self._window:
            q.popleft()
        if len(q) >= self.config.bruteforce_attempts:
            existing = self._findings.get((event.ip,))
            peak = max(len(q), existing.details["peak"] if existing else 0)
            severity = Severity.HIGH if peak >= self.config.bruteforce_attempts * 5 else Severity.MEDIUM
            self._record(
                (event.ip,), event, severity,
                f"{peak} failed SSH logins within {self.config.bruteforce_window}s",
                peak=peak,
            )


class SSHPasswordSpray(Detector):
    """One IP trying many different usernames."""

    rule = "ssh-password-spray"

    def __init__(self, config: Config):
        super().__init__(config)
        self._users: dict[str, set[str]] = defaultdict(set)

    def feed(self, event: Event) -> None:
        if not isinstance(event, SSHEvent) or event.kind not in ("failed", "invalid_user"):
            return
        users = self._users[event.ip]
        users.add(event.user)
        if len(users) >= self.config.spray_users:
            sample = sorted(users)[:10]
            self._record(
                (event.ip,), event, Severity.MEDIUM,
                f"{len(users)} different usernames tried",
                users=sample, distinct_users=len(users),
            )


class SSHSuccessAfterFailures(Detector):
    """A successful login from an IP that has been failing: possible compromise."""

    rule = "ssh-compromise"

    def __init__(self, config: Config):
        super().__init__(config)
        self._failures: dict[str, int] = defaultdict(int)

    def feed(self, event: Event) -> None:
        if not isinstance(event, SSHEvent):
            return
        if event.kind in ("failed", "invalid_user"):
            self._failures[event.ip] += 1
        elif event.kind == "accepted":
            failures = self._failures.get(event.ip, 0)
            if failures >= self.config.compromise_min_failures:
                self._record(
                    (event.ip, event.user), event, Severity.CRITICAL,
                    f"login as '{event.user}' succeeded after {failures} failures",
                    user=event.user, failures_before=failures, method=event.method,
                )
            self._failures[event.ip] = 0


# --- Web ---------------------------------------------------------------------

ATTACK_SIGNATURES: list[tuple[str, Severity, re.Pattern]] = [
    ("sql-injection", Severity.HIGH, re.compile(
        r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+\d+\s*=\s*\d+|'\s*or\s*'|sleep\(\d+\)|benchmark\(|information_schema|;\s*drop\s+table)", re.I)),
    ("xss", Severity.HIGH, re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.I)),
    ("path-traversal", Severity.HIGH, re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini)", re.I)),
    ("command-injection", Severity.CRITICAL, re.compile(r"(;|\||`|\$\()\s*(cat|wget|curl|bash|sh|nc|python|id|whoami)\b", re.I)),
    ("log4shell", Severity.CRITICAL, re.compile(r"\$\{jndi:", re.I)),
    ("sensitive-file", Severity.MEDIUM, re.compile(
        r"(/\.env\b|/\.git/|/wp-config\.php|/\.aws/|/\.ssh/|/id_rsa|\.sql(\.gz)?$|/backup\.(zip|tar)|/phpinfo\.php|/server-status)", re.I)),
    ("admin-probe", Severity.LOW, re.compile(r"(/wp-admin|/wp-login\.php|/phpmyadmin|/administrator/|/xmlrpc\.php|/manager/html)", re.I)),
]

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|acunetix|nessus|openvas|hydra|python-requests|go-http-client|curl/)",
    re.I,
)


class WebAttackSignatures(Detector):
    """Known attack payloads in the request line."""

    rule = "web-attack"

    def feed(self, event: Event) -> None:
        if not isinstance(event, WebEvent):
            return
        target = unquote_plus(unquote_plus(event.path))
        for name, severity, pattern in ATTACK_SIGNATURES:
            if pattern.search(target):
                if event.status < 400 and severity >= Severity.HIGH:
                    severity = Severity.CRITICAL  # the server answered with success: worth a look
                self._record(
                    (event.ip, name), event, severity,
                    f"{name.replace('-', ' ')} attempt",
                    attack=name, sample_path=target[:200],
                )


class WebScanner(Detector):
    """Bursts of 404s or a scanner user agent."""

    rule = "web-scanner"

    def __init__(self, config: Config):
        super().__init__(config)
        self._not_found: dict[str, deque[datetime]] = defaultdict(deque)
        self._window = timedelta(seconds=config.scan_window)

    def feed(self, event: Event) -> None:
        if not isinstance(event, WebEvent):
            return
        tool = SCANNER_AGENTS.search(event.user_agent)
        if tool:
            self._record((event.ip, "ua"), event, Severity.MEDIUM,
                         f"scanner user agent: {tool.group(1)}", tool=tool.group(1).lower())
        if event.status == 404:
            q = self._not_found[event.ip]
            q.append(event.time)
            while q and event.time - q[0] > self._window:
                q.popleft()
            if len(q) >= self.config.scan_404s:
                existing = self._findings.get((event.ip, "404"))
                burst = max(len(q), existing.details["burst"] if existing else 0)
                self._record((event.ip, "404"), event, Severity.MEDIUM,
                             f"{burst} not-found responses within {self.config.scan_window}s",
                             burst=burst)


class WebRateSpike(Detector):
    """More requests per minute from one IP than a human could make."""

    rule = "web-rate"

    def __init__(self, config: Config):
        super().__init__(config)
        self._recent: dict[str, deque[datetime]] = defaultdict(deque)

    def feed(self, event: Event) -> None:
        if not isinstance(event, WebEvent):
            return
        q = self._recent[event.ip]
        q.append(event.time)
        while q and event.time - q[0] > timedelta(seconds=60):
            q.popleft()
        if len(q) >= self.config.rate_limit:
            existing = self._findings.get((event.ip,))
            peak = max(len(q), existing.details["peak_rpm"] if existing else 0)
            severity = Severity.HIGH if peak >= self.config.rate_limit * 3 else Severity.MEDIUM
            self._record((event.ip,), event, severity, f"up to {peak} requests per minute", peak_rpm=peak)


ALL_DETECTORS = [
    SSHBruteForce,
    SSHPasswordSpray,
    SSHSuccessAfterFailures,
    WebAttackSignatures,
    WebScanner,
    WebRateSpike,
]
