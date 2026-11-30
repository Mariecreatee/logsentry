from datetime import datetime
from logsentry import find_flagged_ips


def make_failures(ip, times):
    """Build fake FAILED records for one IP from a list of 'HH:MM:SS' strings."""
    return [
        {
            "timestamp": datetime.strptime("2026-11-23 " + t, "%Y-%m-%d %H:%M:%S"),
            "user": "test",
            "ip": ip,
            "status": "FAILED",
        }
        for t in times
    ]


def test_burst_is_flagged():
    records = make_failures("10.0.0.1", ["08:00:00", "08:00:10", "08:00:20", "08:00:30", "08:00:40"])
    assert find_flagged_ips(records) == ["10.0.0.1"]


def test_slow_failures_not_flagged():
    records = make_failures("10.0.0.2", ["07:00:00", "07:12:00", "07:24:00", "07:36:00", "07:48:00"])
    assert find_flagged_ips(records) == []

def test_exactly_at_window_limit_is_flagged():
    records = make_failures("10.0.0.3", ["08:00:00", "08:00:30", "08:01:00", "08:01:30", "08:02:00"])
    assert find_flagged_ips(records) == ["10.0.0.3"]

def test_just_over_window_limit_not_flagged():
    records = make_failures("10.0.0.4", ["08:00:00", "08:00:30", "08:01:00", "08:01:30", "08:02:01"])
    assert find_flagged_ips(records) == []

def test_below_threshold_not_flagged():
    records = make_failures("10.0.0.5", ["09:00:00", "09:00:10", "09:00:20", "09:00:30"])
    assert find_flagged_ips(records) == []

def test_custom_threshold():
    records = make_failures("10.0.0.6", ["08:00:00", "08:00:10", "08:00:20", "08:00:30", "08:00:40"])
    assert find_flagged_ips(records, threshold=6) == []

def test_only_burst_ip_flagged_in_mixed_log():
    records = make_failures("10.0.0.7", ["09:01:30", "09:01:00", "09:01:40", "09:01:10", "09:01:20"]) + make_failures("10.0.0.8", ["09:10:00", "09:04:10", "09:05:20", "09:08:30", "09:02:40"])
    assert find_flagged_ips(records) == ["10.0.0.7"]