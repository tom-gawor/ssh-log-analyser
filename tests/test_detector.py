from datetime import datetime, timedelta

from detector import (
    find_bursts,
    find_slow_attackers,
    group_times_by_ip,
    to_datetime,
)

START = datetime(2025, 12, 9, 10, 0, 0)


def times(offsets_seconds):
    return [START + timedelta(seconds=s) for s in offsets_seconds]


def test_to_datetime_handles_space_padded_day():
    assert to_datetime("Dec  9 10:14:02", year=2025) == datetime(2025, 12, 9, 10, 14, 2)


def test_group_times_by_ip_sorts_each_list():
    failures = [
        {"time": "Dec  9 10:00:30", "ip": "192.0.2.1"},
        {"time": "Dec  9 10:00:10", "ip": "192.0.2.1"},
        {"time": "Dec  9 10:00:20", "ip": "192.0.2.2"},
    ]
    grouped = group_times_by_ip(failures, year=2025)
    assert grouped["192.0.2.1"] == sorted(grouped["192.0.2.1"])
    assert len(grouped["192.0.2.1"]) == 2
    assert len(grouped["192.0.2.2"]) == 1


def test_burst_detected_when_threshold_met_inside_window():
    data = {"203.0.113.1": times(range(0, 20, 2))}  # 10 failures in 18s
    assert "203.0.113.1" in find_bursts(data, threshold=10, window_seconds=60)


def test_burst_not_detected_when_failures_are_spread_out():
    data = {"203.0.113.1": times(range(0, 1000, 100))}  # 10 failures over 900s
    assert find_bursts(data, threshold=10, window_seconds=60) == {}


def test_burst_not_detected_below_threshold():
    data = {"203.0.113.1": times(range(9))}
    assert find_bursts(data, threshold=10, window_seconds=60) == {}


def test_burst_window_boundary_is_inclusive():
    data = {"203.0.113.1": times([0, 60])}
    assert "203.0.113.1" in find_bursts(data, threshold=2, window_seconds=60)
    assert find_bursts(data, threshold=2, window_seconds=59) == {}


def test_burst_reports_start_of_first_window():
    data = {"203.0.113.1": times([0, 5000, 5001, 5002])}
    result = find_bursts(data, threshold=3, window_seconds=60)
    assert result["203.0.113.1"] == START + timedelta(seconds=5000)


def test_slow_attacker_detected_over_hours():
    data = {"198.51.100.1": times([i * 2400 for i in range(8)])}  # every 40 min
    assert "198.51.100.1" in find_slow_attackers(data, threshold=5, window_hours=6)


def test_slow_detector_skips_excluded_ips():
    data = {"203.0.113.1": times(range(20))}
    bursts = find_bursts(data, threshold=10, window_seconds=60)
    assert find_slow_attackers(data, threshold=5, window_hours=6, exclude=bursts) == {}


def test_few_failures_are_not_flagged_as_slow():
    data = {"192.0.2.10": times([0, 3600])}
    assert find_slow_attackers(data, threshold=5, window_hours=6) == {}
