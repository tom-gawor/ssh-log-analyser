import json

import pytest

import analyser


GOOD = "Dec  9 10:00:0{n} server sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 1 ssh2\n"


def write_log(tmp_path, lines):
    path = tmp_path / "auth.log"
    path.write_bytes("".join(lines).encode("utf-8", errors="replace"))
    return path


def test_load_failures_skips_non_matching_lines(tmp_path):
    path = write_log(tmp_path, [
        GOOD.format(n=1),
        "Dec  9 10:00:02 server sshd[1]: Accepted password for bob from 192.0.2.1 port 1 ssh2\n",
        GOOD.format(n=3),
    ])
    assert len(analyser.load_failures(path)) == 2


def test_load_failures_survives_invalid_bytes(tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes(b"\xff\xfe garbage line\n" + GOOD.format(n=1).encode())
    assert len(analyser.load_failures(path)) == 1


def test_count_by_ip():
    failures = [{"ip": "a"}, {"ip": "a"}, {"ip": "b"}]
    assert analyser.count_by_ip(failures).most_common(1) == [("a", 2)]


def run_cli(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["analyser.py", *argv])
    analyser.main()


def test_cli_missing_file_exits_with_message(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, "does_not_exist.log")
    assert "not found" in str(exc.value)


def test_cli_json_output_flags_burst(monkeypatch, tmp_path, capsys):
    path = write_log(tmp_path, [GOOD.format(n=n) for n in range(10)])
    run_cli(monkeypatch, str(path), "--json", "--year", "2025")
    data = json.loads(capsys.readouterr().out)
    assert data["total_failures"] == 10
    assert "203.0.113.5" in data["fast_attackers"]


def test_cli_no_failures_exits(monkeypatch, tmp_path):
    path = write_log(tmp_path, ["nothing relevant here\n"])
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, str(path))
    assert "No failed logins" in str(exc.value)
