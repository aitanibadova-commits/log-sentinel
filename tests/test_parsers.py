from datetime import datetime

from sentinel.parsers import parse_ssh_line, parse_web_line, sniff_format


def test_ssh_failed_password_invalid_user():
    e = parse_ssh_line(
        "Nov 28 10:01:02 web-01 sshd[1234]: Failed password for invalid user oracle from 203.0.113.5 port 4242 ssh2",
        year=2026,
    )
    assert e.kind == "failed"
    assert e.user == "oracle"
    assert e.ip == "203.0.113.5"
    assert e.method == "password"
    assert e.time == datetime(2026, 11, 28, 10, 1, 2)


def test_ssh_accepted_publickey():
    e = parse_ssh_line("Nov  3 07:00:00 h sshd[1]: Accepted publickey for deploy from 198.51.100.10 port 1 ssh2: ED25519", 2026)
    assert (e.kind, e.user, e.method) == ("accepted", "deploy", "publickey")
    assert e.time.day == 3


def test_ssh_iso_timestamp_and_ipv6():
    e = parse_ssh_line("2026-11-28T10:01:02.123456+04:00 web sshd[9]: Invalid user test from 2001:db8::7 port 22")
    assert e.kind == "invalid_user"
    assert e.ip == "2001:db8::7"
    assert e.time == datetime(2026, 11, 28, 10, 1, 2, 123456)


def test_ssh_ignores_other_lines():
    assert parse_ssh_line("Nov 28 10:01:02 web-01 CRON[1]: (root) CMD (run-parts)") is None
    assert parse_ssh_line("Nov 28 10:01:02 web-01 sshd[1]: Server listening on 0.0.0.0 port 22.") is None


def test_web_combined():
    e = parse_web_line(
        '203.0.113.9 - - [28/Nov/2026:10:00:00 +0400] "GET /a?b=1 HTTP/1.1" 404 512 "-" "curl/8.5.0"'
    )
    assert (e.ip, e.method, e.path, e.status, e.size) == ("203.0.113.9", "GET", "/a?b=1", 404, 512)
    assert e.user_agent == "curl/8.5.0"


def test_web_common_format_and_dash_size():
    e = parse_web_line('198.51.100.1 - bob [28/Nov/2026:10:00:00 +0000] "POST /login HTTP/2.0" 302 -')
    assert e.size == 0 and e.status == 302 and e.user_agent == ""


def test_web_rejects_garbage():
    assert parse_web_line("hello world") is None


def test_sniff():
    web = ['1.2.3.4 - - [28/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"']
    ssh = ["Nov 28 10:01:02 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"]
    assert sniff_format(web) == "web"
    assert sniff_format(ssh) == "ssh"
    assert sniff_format(["nothing here"]) is None
