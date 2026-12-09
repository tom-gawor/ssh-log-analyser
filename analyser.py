"""SSH log analyser: flags brute-force activity in Linux auth logs."""

import argparse
import json
import sys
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


def build_parser():
    parser = argparse.ArgumentParser(
        description="Detect SSH brute-force attempts in an auth log."
    )
    parser.add_argument(
        "logfile", nargs="?", default="sample_logs/auth.log",
        help="path to the auth log (default: sample_logs/auth.log)",
    )
    parser.add_argument("--burst-threshold", type=int, default=10,
                        help="failures needed to count as a burst (default: 10)")
    parser.add_argument("--burst-window", type=int, default=60,
                        help="burst window in seconds (default: 60)")
    parser.add_argument("--slow-threshold", type=int, default=5,
                        help="failures needed to count as slow attacker (default: 5)")
    parser.add_argument("--slow-hours", type=int, default=6,
                        help="slow-attacker window in hours (default: 6)")
    parser.add_argument("--top", type=int, default=5,
                        help="how many IPs to show in the summary (default: 5)")
    parser.add_argument("--year", type=int, default=None,
                        help="year the log was written (auth logs omit it; default: current year)")
    parser.add_argument("--json", action="store_true",
                        help="print results as JSON instead of text")
    return parser


def analyse(failures, args):
    """Run both detectors and return the results as plain data."""
    times_by_ip = group_times_by_ip(failures, args.year)
    bursts = find_bursts(times_by_ip, args.burst_threshold, args.burst_window)
    slow = find_slow_attackers(
        times_by_ip, args.slow_threshold, args.slow_hours, exclude=bursts
    )
    return {
        "total_failures": len(failures),
        "top_ips": count_by_ip(failures).most_common(args.top),
        "fast_attackers": {ip: t.isoformat() for ip, t in bursts.items()},
        "slow_attackers": {ip: t.isoformat() for ip, t in slow.items()},
    }


def print_report(results, args):
    print(f"Total failed logins: {results['total_failures']}\n")
    print("Failed attempts per IP")
    for ip, n in results["top_ips"]:
        print(f"  {ip:<16} {n}")

    print(f"\nFast attackers ({args.burst_threshold}+ failures within {args.burst_window}s)")
    for ip, start in results["fast_attackers"].items():
        print(f"  {ip:<16} first burst at {start}")
    if not results["fast_attackers"]:
        print("  none detected")

    print(f"\nSlow attackers ({args.slow_threshold}+ failures within {args.slow_hours}h)")
    for ip, start in results["slow_attackers"].items():
        print(f"  {ip:<16} window starts at {start}")
    if not results["slow_attackers"]:
        print("  none detected")


def main():
    args = build_parser().parse_args()

    try:
        failures = load_failures(args.logfile)
    except FileNotFoundError:
        sys.exit(f"Error: log file not found: {args.logfile}")
    except PermissionError:
        sys.exit(f"Error: no permission to read {args.logfile} (try sudo for system logs)")

    if not failures:
        sys.exit("No failed logins found")

    results = analyse(failures, args)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_report(results, args)


if __name__ == "__main__":
    main()