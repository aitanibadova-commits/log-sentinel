"""Detection thresholds. Defaults are sane; override them with a TOML file."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


@dataclass
class Config:
    # SSH
    bruteforce_attempts: int = 8           # failed logins ...
    bruteforce_window: int = 300           # ... within this many seconds
    spray_users: int = 5                   # distinct usernames tried from one IP
    compromise_min_failures: int = 5       # failures before a success = suspicious

    # Web
    scan_404s: int = 20                    # 404 responses from one IP ...
    scan_window: int = 120                 # ... within this many seconds
    rate_limit: int = 300                  # requests per minute from one IP
    min_severity: str = "low"

    allowlist: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])

    @classmethod
    def load(cls, path: str | Path | None) -> "Config":
        if path is None:
            return cls()
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown config keys: {', '.join(sorted(unknown))}")
        return cls(**data)
