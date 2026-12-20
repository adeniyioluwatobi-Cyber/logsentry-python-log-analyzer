import sys
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logsentry import find_suspicious_bursts

def create_records(interval_seconds):
    start = datetime(2026, 12, 19, 10, 0, 0)

    records = []

    for i in range(5):
        records.append({
            "timestamp": start + timedelta(
                seconds=i * interval_seconds
            ),
            "username": "admin",
            "ip": "192.168.1.200",
            "status": "FAILED"
        })

    return records


def test_brute_force_within_two_minutes():
    records = create_records(20)

    alerts = find_suspicious_bursts(records, "ip")

    assert len(alerts) == 1
    assert alerts[0]["identifier"] == "192.168.1.200"
    assert alerts[0]["count"] == 5


def test_five_failures_spread_over_one_hour():
    records = create_records(900)

    alerts = find_suspicious_bursts(records, "ip")

    assert len(alerts) == 0


def test_fewer_than_five_failures():
    records = create_records(20)[:4]

    alerts = find_suspicious_bursts(records, "ip")

    assert len(alerts) == 0


def test_detection_per_username():
    records = create_records(20)

    alerts = find_suspicious_bursts(
        records, "username"
    )

    assert len(alerts) == 1
    assert alerts[0]["identifier"] == "admin"
