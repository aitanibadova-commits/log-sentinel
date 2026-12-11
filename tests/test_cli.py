import json
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel.cli import main
from sentinel.config import Config

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.fixture(scope="session", autouse=True)
def sample_logs():
    if not (SAMPLES / "auth.log").exists():
        subprocess.run([sys.executable, str(SAMPLES / "generate.py")], check=True)


def test_analyze_samples_json(tmp_path):
    out = tmp_path / "r.json"
    code = main(["analyze", str(SAMPLES / "auth.log"), str(SAMPLES / "access.log"), "--year", "2026",
                 "-f", "json", "-o", str(out)])
    assert code == 1  # high/critical findings present
    data = json.loads(out.read_text())
    rules = {f["rule"] for f in data["findings"]}
    assert {"ssh-bruteforce", "ssh-compromise", "web-attack", "web-scanner", "web-rate"} <= rules
    ips = {f["ip"] for f in data["findings"]}
    assert "198.51.100.23" not in ips  # user with a typo is not an attacker
    assert data["stats"]["unique_ips"] > 50


def test_html_report(tmp_path):
    out = tmp_path / "r.html"
    main(["analyze", str(SAMPLES / "access.log"), "-f", "html", "-o", str(out)])
    html = out.read_text()
    assert "<script>alert" not in html  # payloads must be escaped
    assert "&lt;script&gt;alert" in html
    assert "Top offenders" in html


def test_gzip_input(tmp_path):
    import gzip
    gz = tmp_path / "auth.log.gz"
    gz.write_bytes(gzip.compress((SAMPLES / "auth.log").read_bytes()))
    assert main(["analyze", str(gz), "--year", "2026", "-f", "json", "-o", str(tmp_path / "x.json")]) == 1


def test_unknown_format(tmp_path, capsys):
    f = tmp_path / "x.log"
    f.write_text("just some text\n")
    assert main(["analyze", str(f)]) == 2


def test_config_rejects_typos(tmp_path):
    f = tmp_path / "c.toml"
    f.write_text("bruteforce_atempts = 3\n")
    with pytest.raises(ValueError, match="unknown config keys"):
        Config.load(f)
