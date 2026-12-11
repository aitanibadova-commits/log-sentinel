from __future__ import annotations

import argparse
import gzip
import itertools
import sys
import time
from collections.abc import Iterator
from pathlib import Path

from . import __version__
from .config import Config
from .engine import Engine
from .models import Severity
from .parsers import parse_lines, sniff_format
from .report import COLORS, RESET, render_html, render_json, render_text, use_color


def open_log(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def counted(lines, engine: Engine) -> Iterator[str]:
    for line in lines:
        engine.stats.lines += 1
        yield line


def analyze_file(path: Path, engine: Engine, fmt: str | None, year: int | None) -> str:
    with open_log(path) as fh:
        head = list(itertools.islice(fh, 50))
        detected = fmt or sniff_format(head)
        if detected is None:
            raise ValueError(f"{path}: could not recognize the log format, use --format-in")
        lines = itertools.chain(head, fh)
        for event in parse_lines(counted(lines, engine), detected, year):
            engine.feed(event)
    return detected


def cmd_analyze(args) -> int:
    config = Config.load(args.config)
    if args.min_severity:
        config.min_severity = args.min_severity
    engine = Engine(config)

    for name in args.logs:
        path = Path(name)
        try:
            fmt = analyze_file(path, engine, args.format_in, args.year)
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"[{fmt}] {path}", file=sys.stderr)

    findings = engine.findings()
    if args.output_format == "json":
        text = render_json(findings, engine.stats)
    elif args.output_format == "html":
        text = render_html(findings, engine.stats)
    else:
        text = render_text(findings, engine.stats, color=use_color() and not args.output)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(text)

    # Exit code is useful in cron/CI: 1 when something high or worse was found.
    return 1 if any(f.severity >= Severity.HIGH for f in findings) else 0


def follow(path: Path, interval: float = 0.5) -> Iterator[str]:
    """Like `tail -F`: yields new lines and survives log rotation."""
    fh = path.open("r", encoding="utf-8", errors="replace")
    fh.seek(0, 2)
    inode = path.stat().st_ino
    while True:
        line = fh.readline()
        if line:
            yield line
            continue
        time.sleep(interval)
        try:
            if path.stat().st_ino != inode or path.stat().st_size < fh.tell():
                fh.close()
                fh = path.open("r", encoding="utf-8", errors="replace")
                inode = path.stat().st_ino
        except FileNotFoundError:
            continue


def cmd_watch(args) -> int:
    path = Path(args.log)
    engine = Engine(Config.load(args.config))
    with open_log(path) as fh:
        fmt = args.format_in or sniff_format(itertools.islice(fh, 50))
    if fmt is None:
        print("error: could not recognize the log format, use --format-in", file=sys.stderr)
        return 2

    color = use_color()
    seen: dict[tuple, Severity] = {}
    print(f"watching {path} ({fmt}), Ctrl+C to stop", file=sys.stderr)
    try:
        for event in parse_lines(follow(path), fmt, args.year):
            engine.feed(event)
            for f in engine.findings():
                # alert once per (rule, ip, kind) and again only if it gets worse
                kind = f.details.get("attack") or f.details.get("tool") or f.details.get("user") or ("404" if "burst" in f.details else "")
                key = (f.rule, f.ip, kind)
                if seen.get(key) is not None and seen[key] >= f.severity:
                    continue
                seen[key] = f.severity
                tag = f"{f.severity.label.upper():<8}"
                if color:
                    tag = f"{COLORS[f.severity]}{tag}{RESET}"
                print(f"{f.last_seen:%H:%M:%S} {tag} {f.ip:<16} {f.rule:<20} {f.summary}", flush=True)
    except KeyboardInterrupt:
        pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel", description="Detect attacks in SSH and web server logs.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", help="TOML file with thresholds")
    common.add_argument("--format-in", choices=["ssh", "web"], help="skip auto-detection")
    common.add_argument("--year", type=int, help="year for syslog timestamps without one")

    a = sub.add_parser("analyze", parents=[common], help="analyze one or more log files (.gz ok)")
    a.add_argument("logs", nargs="+")
    a.add_argument("-f", "--output-format", choices=["text", "json", "html"], default="text")
    a.add_argument("-o", "--output", help="write the report to a file")
    a.add_argument("--min-severity", choices=[s.label for s in Severity])
    a.set_defaults(func=cmd_analyze)

    w = sub.add_parser("watch", parents=[common], help="follow a live log and alert in real time")
    w.add_argument("log")
    w.set_defaults(func=cmd_watch)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
