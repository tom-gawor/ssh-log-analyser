#!/usr/bin/env python3
"""Generate a fake SSH auth.log for testing the log analyser.

Uses only reserved documentation IP ranges (RFC 5737), so no real
addresses or data end up in your repo.

Usage:
    python generate_sample_log.py                      # writes sample_logs/auth.log
    python generate_sample_log.py -o my.log --seed 7
"""

import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path

HOSTNAME = "server"

# Reserved for documentation: safe to publish.
ATTACKER_IPS = ["203.0.113.45", "203.0.113.99", "198.51.100.23"]
LEGIT_IPS = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]

LEGIT_USERS = ["alice", "bob", "carol"]
ATTACK_USERNAMES = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "pi"]


def fmt(ts: datetime, pid: int, message: str) -> str:
    # auth.log timestamps look like "Dec  9 10:14:02" (day is space-padded)
    stamp = f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')}"
    return f"{stamp} {HOSTNAME} sshd[{pid}]: {message}"


def legit_events(start: datetime, hours: int, rng: random.Random):
    """Normal activity: successful logins plus the odd typo'd password."""
    events = []
    for _ in range(hours * 2):
        ts = start + timedelta(seconds=rng.randint(0, hours * 3600))
        user = rng.choice(LEGIT_USERS)
        ip = rng.choice(LEGIT_IPS)
        port = rng.randint(40000, 65000)
        pid = rng.randint(1000, 9999)
        if rng.random() < 0.15:
            events.append((ts, fmt(ts, pid, f"Failed password for {user} from {ip} port {port} ssh2")))
            ts = ts + timedelta(seconds=rng.randint(5, 20))
        events.append((ts, fmt(ts, pid, f"Accepted password for {user} from {ip} port {port} ssh2")))
    return events


def attack_burst(ip: str, start: datetime, attempts: int, rng: random.Random):
    """A brute-force burst: many failures from one IP in a short window."""
    events = []
    ts = start
    pid = rng.randint(1000, 9999)
    for _ in range(attempts):
        ts += timedelta(seconds=rng.randint(1, 4))
        user = rng.choice(ATTACK_USERNAMES)
        port = rng.randint(40000, 65000)
        if user == "root":
            msg = f"Failed password for root from {ip} port {port} ssh2"
        else:
            msg = f"Failed password for invalid user {user} from {ip} port {port} ssh2"
        events.append((ts, fmt(ts, pid, msg)))
    return events


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", default="sample_logs/auth.log")
    parser.add_argument("--seed", type=int, default=42, help="random seed for reproducible output")
    parser.add_argument("--hours", type=int, default=6, help="hours of log to simulate")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    start = datetime.now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=args.hours)

    events = legit_events(start, args.hours, rng)

    # Two clear brute-force bursts, plus one slow "low and slow" attacker
    # that a naive threshold might miss (good for improving your detector later).
    events += attack_burst(ATTACKER_IPS[0], start + timedelta(hours=1), 60, rng)
    events += attack_burst(ATTACKER_IPS[1], start + timedelta(hours=3, minutes=20), 35, rng)
    for i in range(8):
        events += attack_burst(ATTACKER_IPS[2], start + timedelta(minutes=40 * i), 1, rng)

    events.sort(key=lambda e: e[0])

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(line for _, line in events) + "\n")
    print(f"Wrote {len(events)} lines to {out}")


if __name__ == "__main__":
    main()
