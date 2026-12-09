from collections import Counter

from detector import find_bursts, find_slow_attackers, group_times_by_ip
from log_parser import parse_line


def load_failures(path):
    """Return a list of dicts, one per failed login."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return [r for line in f if (r := parse_line(line))]


def count_by_ip(failures):
    """Return a Counter mapping IP -> number of failed attempts."""
    return Counter(failure["ip"] for failure in failures)


if __name__ == "__main__":
    failures = load_failures("sample_logs/auth.log")
    if not failures:
        print("No failed logins found")
        raise SystemExit

    print("Failed attempts per IP")
    for ip, n in count_by_ip(failures).most_common(5):
        print(f"  {ip:<16} {n}")

    times_by_ip = group_times_by_ip(failures)

    bursts = find_bursts(times_by_ip, threshold=10, window_seconds=60)
    print("\nFast attackers (10+ failures within 60s)")
    if bursts:
        for ip, start in bursts.items():
            print(f"  {ip:<16} first burst at {start:%H:%M:%S}")
    else:
        print("  none detected")

    slow = find_slow_attackers(times_by_ip, threshold=5, window_hours=6, exclude=bursts)
    print("\nSlow attackers (5+ failures within 6h)")
    if slow:
        for ip, start in slow.items():
            print(f"  {ip:<16} window starts at {start:%H:%M:%S}")
    else:
        print("  none detected")