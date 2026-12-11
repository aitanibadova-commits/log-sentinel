"""Output formats: terminal table, JSON and a self-contained HTML report."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from datetime import datetime
from html import escape

from . import __version__
from .engine import Stats, top_offenders
from .models import Finding, Severity

COLORS = {
    Severity.LOW: "\033[36m",
    Severity.MEDIUM: "\033[33m",
    Severity.HIGH: "\033[31m",
    Severity.CRITICAL: "\033[1;97;41m",
}
RESET = "\033[0m"


def use_color(stream=sys.stdout) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def render_text(findings: list[Finding], stats: Stats, color: bool = False) -> str:
    out = [f"Analyzed {stats.lines} lines, {stats.events} events from {len(stats.ips)} IPs."]
    if not findings:
        out.append("No threats detected.")
        return "\n".join(out)

    counts = Counter(f.severity for f in findings)
    out.append(
        "Findings: " + ", ".join(f"{counts[s]} {s.label}" for s in sorted(counts, reverse=True)) + "\n"
    )
    for f in findings:
        tag = f"{f.severity.label.upper():<8}"
        if color:
            tag = f"{COLORS[f.severity]}{tag}{RESET}"
        out.append(f"{tag} {f.ip:<16} {f.rule:<20} {f.summary}  (x{f.count})")

    out.append("\nTop offenders:")
    for ip, rules, sev in top_offenders(findings, 5):
        out.append(f"  {ip:<16} {rules} rule(s), worst: {sev.label}")
    return "\n".join(out)


def render_json(findings: list[Finding], stats: Stats) -> str:
    return json.dumps(
        {
            "generated": datetime.now().isoformat(timespec="seconds"),
            "version": __version__,
            "stats": {"lines": stats.lines, "events": stats.events, "unique_ips": len(stats.ips),
                      "by_source": dict(stats.by_source)},
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
        ensure_ascii=False,
    )


_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>log-sentinel report</title>
<style>
:root{{--bg:#0d1117;--card:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;
--low:#58a6ff;--medium:#d29922;--high:#f85149;--critical:#ff3b6b}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:32px}}
h1{{margin:0 0 4px;font-size:22px}}.muted{{color:var(--muted)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}}
.card b{{display:block;font-size:26px}}.card.critical b{{color:var(--critical)}}.card.high b{{color:var(--high)}}
.card.medium b{{color:var(--medium)}}.card.low b{{color:var(--low)}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
.sev{{display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600}}
.sev.low{{background:#0c2d6b;color:var(--low)}}.sev.medium{{background:#3b2a05;color:var(--medium)}}
.sev.high{{background:#4a1214;color:var(--high)}}.sev.critical{{background:var(--critical);color:#fff}}
details summary{{cursor:pointer;color:var(--muted)}}pre{{white-space:pre-wrap;word-break:break-all;
background:#010409;padding:10px;border-radius:6px;font-size:12px;margin:8px 0 0}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}h2{{margin:32px 0 12px;font-size:16px}}
</style></head><body>
<h1>🛡 log-sentinel report</h1>
<div class="muted">Generated {generated} · {lines} lines · {events} events · {ips} unique IPs</div>
<div class="grid">{cards}</div>
<h2>Top offenders</h2>
<table><tr><th>IP</th><th>Rules triggered</th><th>Worst severity</th></tr>{offenders}</table>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>IP</th><th>Rule</th><th>What happened</th><th>Seen</th></tr>{rows}</table>
<p class="muted">log-sentinel {version}</p>
</body></html>
"""


def render_html(findings: list[Finding], stats: Stats) -> str:
    counts = Counter(f.severity for f in findings)
    cards = "".join(
        f'<div class="card {s.label}"><b>{counts.get(s, 0)}</b>{s.label}</div>'
        for s in sorted(Severity, reverse=True)
    )
    offenders = "".join(
        f"<tr><td><code>{escape(ip)}</code></td><td>{n}</td><td><span class='sev {sev.label}'>{sev.label}</span></td></tr>"
        for ip, n, sev in top_offenders(findings)
    ) or "<tr><td colspan=3 class='muted'>None</td></tr>"

    rows = []
    for f in findings:
        evidence = "\n".join(escape(e) for e in f.evidence)
        payload = f.details.get("sample_path")
        if payload:
            evidence = f"decoded: {escape(payload)}\n\n{evidence}"
        rows.append(
            "<tr>"
            f"<td><span class='sev {f.severity.label}'>{f.severity.label}</span></td>"
            f"<td><code>{escape(f.ip)}</code></td>"
            f"<td>{escape(f.rule)}</td>"
            f"<td>{escape(f.summary)} <span class='muted'>×{f.count}</span>"
            f"<details><summary>evidence</summary><pre>{evidence}</pre></details></td>"
            f"<td class='muted'>{f.first_seen:%Y-%m-%d %H:%M:%S}<br>{f.last_seen:%Y-%m-%d %H:%M:%S}</td>"
            "</tr>"
        )
    return _HTML.format(
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        lines=stats.lines, events=stats.events, ips=len(stats.ips),
        cards=cards, offenders=offenders,
        rows="".join(rows) or "<tr><td colspan=5 class='muted'>No threats detected 🎉</td></tr>",
        version=__version__,
    )
