from collections import defaultdict
from datetime import datetime


def to_datetime(stamp, year=None):
    """Convert 'Dec  9 10:14:02' to a datetime (auth logs have no year)."""
    year = year or datetime.now().year
    return datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")


def group_times_by_ip(failures, year=None):
    """Return {ip: [datetime, ...]} with each list sorted oldest to newest."""
    times_by_ip = defaultdict(list)
    for failure in failures:
        times_by_ip[failure["ip"]].append(to_datetime(failure["time"], year))
    return {ip: sorted(times) for ip, times in times_by_ip.items()}


def find_windows(times_by_ip, threshold, window_seconds):
    """Return {ip: start_of_first_window} for IPs with `threshold` failures
    inside any `window_seconds` window.

    Times are sorted, so a group of `threshold` consecutive failures starts at
    times[i] and ends at times[i + threshold - 1]; if those two are close enough,
    everything in between is too.
    """
    hits = {}
    for ip, times in times_by_ip.items():
        for i in range(len(times) - threshold + 1):
            span = (times[i + threshold - 1] - times[i]).total_seconds()
            if span <= window_seconds:
                hits[ip] = times[i]
                break
    return hits


def find_bursts(times_by_ip, threshold=10, window_seconds=60):
    """Fast and noisy: many failures in a short window."""
    return find_windows(times_by_ip, threshold, window_seconds)


def find_slow_attackers(times_by_ip, threshold=5, window_hours=6, exclude=()):
    """Low and slow: a handful of failures spread over hours.

    IPs already caught as bursts are skipped so each IP gets one label.
    """
    hits = find_windows(times_by_ip, threshold, window_hours * 3600)
    return {ip: start for ip, start in hits.items() if ip not in exclude}