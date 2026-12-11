from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from .config import Config
from .detectors import ALL_DETECTORS, Detector
from .models import Event, Finding, Severity


@dataclass
class Stats:
    lines: int = 0
    events: int = 0
    by_source: Counter = field(default_factory=Counter)
    ips: set[str] = field(default_factory=set)


class Engine:
    """Runs every detector over a stream of events."""

    def __init__(self, config: Config | None = None, detectors: Iterable[type[Detector]] = ALL_DETECTORS):
        self.config = config or Config()
        self.detectors = [cls(self.config) for cls in detectors]
        self.stats = Stats()
        self._allow = set(self.config.allowlist)

    def feed(self, event: Event) -> None:
        self.stats.events += 1
        self.stats.by_source[type(event).__name__.removesuffix("Event").lower()] += 1
        self.stats.ips.add(event.ip)
        if event.ip in self._allow:
            return
        for d in self.detectors:
            d.feed(event)

    def run(self, events: Iterable[Event]) -> list[Finding]:
        for e in events:
            self.feed(e)
        return self.findings()

    def findings(self) -> list[Finding]:
        threshold = Severity[self.config.min_severity.upper()]
        result = [f for d in self.detectors for f in d.findings() if f.severity >= threshold]
        return sorted(result, key=lambda f: (-f.severity, -f.count, f.first_seen))


def top_offenders(findings: list[Finding], n: int = 10) -> list[tuple[str, int, Severity]]:
    """IPs ranked by worst severity, then by how many rules they tripped."""
    by_ip: dict[str, list[Finding]] = {}
    for f in findings:
        by_ip.setdefault(f.ip, []).append(f)
    ranked = sorted(
        by_ip.items(),
        key=lambda kv: (-max(f.severity for f in kv[1]), -len(kv[1]), -sum(f.count for f in kv[1])),
    )
    return [(ip, len(fs), max(f.severity for f in fs)) for ip, fs in ranked[:n]]
