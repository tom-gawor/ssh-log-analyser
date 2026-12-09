# SSH Log Analyser

A small Python command-line tool that reads Linux SSH authentication logs and flags brute-force login attempts. It detects two attack patterns:

- **Fast and noisy:** many failed logins from one IP address in a short window.
- **Low and slow:** a handful of failed logins from one IP spread over several hours, designed to slip under simple rate limits.

I built this as a first-year Cybersecurity and Digital Forensics student to practise log analysis, detection logic, and writing testable Python. It has no external dependencies.

## Features

- Parses failed SSH logins (valid and invalid usernames) from `auth.log`-style files
- Counts failures per source IP
- Detects brute-force bursts with a sliding-window algorithm
- Separately detects low-and-slow attackers, without double-reporting IPs already caught as bursts
- Every threshold is adjustable from the command line
- Text report or machine-readable JSON output
- Includes a generator for realistic fake logs using reserved documentation IP addresses, so no real data is needed to try it
- Covered by a `pytest` suite

## Quick start

Requires Python 3.8 or newer.

```bash
git clone https://github.com/tom-gawor/ssh-log-analyser.git
cd ssh-log-analyser

# Generate a fake log to try it on
python generate_sample_log.py

# Run the analyser
python analyser.py
```

## Example output

```
Total failed logins: 105

Failed attempts per IP
  203.0.113.45     60
  203.0.113.99     35
  198.51.100.23    8
  192.0.2.10       2

Fast attackers (10+ failures within 60s)
  203.0.113.45     first burst at 2026-12-09T13:00:02
  203.0.113.99     first burst at 2026-12-09T15:20:01

Slow attackers (5+ failures within 6h)
  198.51.100.23    window starts at 2026-12-09T12:00:01
```

The sample log contains two obvious brute-force bursts, one slow attacker, and a legitimate user who mistyped a password twice. Only the attackers are flagged. Timestamps in your output will differ because the generator builds the log relative to the current time.

## Usage

```bash
python analyser.py [logfile] [options]
```

| Option | Default | Description |
|---|---|---|
| `logfile` | `sample_logs/auth.log` | Path to the auth log |
| `--burst-threshold N` | 10 | Failures needed to count as a burst |
| `--burst-window SECONDS` | 60 | Window for burst detection |
| `--slow-threshold N` | 5 | Failures needed to count as a slow attacker |
| `--slow-hours HOURS` | 6 | Window for slow-attacker detection |
| `--top N` | 5 | Number of IPs shown in the summary |
| `--year YYYY` | current year | Year the log was written (auth logs omit it) |
| `--json` | off | Print results as JSON |

Examples:

```bash
# Analyse a real system log (usually needs elevated permissions)
sudo python analyser.py /var/log/auth.log

# Stricter burst detection
python analyser.py --burst-threshold 5 --burst-window 30

# Analyse an older log and save the results
python analyser.py --year 2025 old_auth.log --json > report.json
```

## How it works

1. **Parse:** a regular expression extracts the timestamp, username, and source IP from each `Failed password` line. Other lines are ignored.
2. **Group:** failure timestamps are grouped by IP and sorted.
3. **Detect:** for each IP, a sliding window checks whether any `N` consecutive failures fall within `W` seconds. Because the timestamps are sorted, it is enough to compare the first and last failure in each group of `N`, so each IP needs only a single pass through its timestamps.
4. **Report:** the same window function powers both detectors. Bursts use a small window (seconds), slow attackers use a large one (hours). IPs already flagged as bursts are excluded from the slow list.

## Project structure

```
ssh-log-analyser/
├── analyser.py            # CLI entry point and report output
├── detector.py            # Timestamp grouping and sliding-window detection
├── log_parser.py          # Regex parsing of log lines
├── generate_sample_log.py # Fake log generator (safe, reserved IPs only)
├── pytest.ini
├── sample_logs/
└── tests/
```

## Running the tests

```bash
pip install pytest
pytest -v
```

The tests cover the parser, the window boundary conditions (for example, exactly 60 seconds is flagged while 59 is not), the slow-attacker exclusion logic, and the CLI behaviour including error handling.

## Tuning and limitations

Detection thresholds are a trade-off between catching attackers and flagging legitimate users, and this tool is deliberately simple:

- **False positives:** with `--slow-threshold 2`, a real user who mistypes their password twice is flagged. The defaults are a starting point, not a universal setting.
- **Distributed attacks:** the detection is per IP. An attacker spreading attempts across many addresses will not trigger either rule.
- **Single log format:** it parses the standard OpenSSH `Failed password` message. Other failure types (for example, failed public-key attempts) are not covered.
- **No year in the logs:** syslog-style timestamps omit the year, so analysis across a year boundary may be wrong unless handled with `--year`.
- **Detection only:** it reports activity and does not block anything. It is not a replacement for tools like fail2ban or a SIEM.

## Ideas for future work

- Track the number of *distinct usernames* tried per IP, since attackers guess names like `admin` and `oracle` while real users repeat their own
- Parse successful logins that follow a burst, which would indicate a possible compromise
- Support additional message formats (invalid users, key-based failures, `journalctl` output)
- Add IP geolocation or reputation lookups
- Export results to CSV

## A note on data

All sample data in this repository is generated and uses IP ranges reserved for documentation (RFC 5737). Do not commit real logs from systems you use.

## Licence

MIT. See `LICENSE`.
