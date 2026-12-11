from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True, slots=True)
class SSHEvent:
    """One interesting line from sshd's auth log."""

    time: datetime
    host: str
    kind: str  # "failed" | "accepted" | "invalid_user" | "disconnect"
    ip: str
    user: str
    method: str = ""
    raw: str = field(default="", compare=False, repr=False)


@dataclass(frozen=True, slots=True)
class WebEvent:
    """One request from an nginx/apache access log (combined format)."""

    time: datetime
    ip: str
    method: str
    path: str
    status: int
    size: int
    referrer: str
    user_agent: str
    raw: str = field(default="", compare=False, repr=False)


Event = SSHEvent | WebEvent


@dataclass(slots=True)
class Finding:
    rule: str
    severity: Severity
    ip: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    count: int = 1
    evidence: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    MAX_EVIDENCE = 5

    def add_evidence(self, line: str) -> None:
        if line and len(self.evidence) < self.MAX_EVIDENCE:
            self.evidence.append(line)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "ip": self.ip,
            "summary": self.summary,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "details": self.details,
            "evidence": self.evidence,
        }
