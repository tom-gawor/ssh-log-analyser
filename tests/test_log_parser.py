from log_parser import parse_line


def test_parses_failed_password_for_valid_user():
    line = "Dec  9 10:14:02 server sshd[1234]: Failed password for alice from 192.0.2.10 port 52211 ssh2"
    assert parse_line(line) == {"time": "Dec  9 10:14:02", "user": "alice", "ip": "192.0.2.10"}


def test_parses_failed_password_for_invalid_user():
    line = "Dec 10 03:00:01 server sshd[99]: Failed password for invalid user admin from 203.0.113.45 port 40000 ssh2"
    result = parse_line(line)
    assert result["user"] == "admin"
    assert result["ip"] == "203.0.113.45"


def test_ignores_successful_login():
    line = "Dec  9 10:14:30 server sshd[1234]: Accepted password for alice from 192.0.2.10 port 52211 ssh2"
    assert parse_line(line) is None


def test_ignores_unrelated_and_empty_lines():
    assert parse_line("") is None
    assert parse_line("Dec  9 10:00:00 server CRON[55]: session opened for user root") is None
