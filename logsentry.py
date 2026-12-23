import re
import csv
import json
import argparse

from datetime import datetime, timedelta
from collections import Counter, defaultdict, deque
from pathlib import Path


# ==========================================
# LOGSENTRY - WEEK 3 ALERT REPORTING ENGINE
# ==========================================

THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

CUSTOM_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[a-zA-Z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

LINUX_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: "
    r"(?P<message>.*)$"
)

FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from "
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted password for "
    r"(?P<username>\S+) from "
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)


def parse_custom_line(line):
    match = CUSTOM_PATTERN.match(line.strip())

    if not match:
        return None

    record = match.groupdict()

    record["timestamp"] = datetime.strptime(
        record["timestamp"],
        "%Y-%m-%d %H:%M:%S"
    )

    return record


def parse_linux_line(line, year):
    match = LINUX_PATTERN.match(line.strip())

    if not match:
        return None

    message = match.group("message")

    failed = FAILED_PATTERN.search(message)
    successful = SUCCESS_PATTERN.search(message)

    if failed:
        details = failed.groupdict()
        status = "FAILED"

    elif successful:
        details = successful.groupdict()
        status = "SUCCESS"

    else:
        return None

    timestamp_text = (
        f"{year} {match.group('month')} "
        f"{match.group('day')} {match.group('time')}"
    )

    timestamp = datetime.strptime(
        timestamp_text,
        "%Y %b %d %H:%M:%S"
    )

    return {
        "timestamp": timestamp,
        "username": details["username"],
        "ip": details["ip"],
        "status": status
    }


def load_logs(filename, log_format):

    records = []
    malformed = 0

    current_year = datetime.now().year

    with open(filename, "r", encoding="utf-8") as file:

        for line in file:

            try:
                if log_format == "custom":
                    record = parse_custom_line(line)

                elif log_format == "linux":
                    record = parse_linux_line(
                        line, current_year
                    )

                else:
                    raise ValueError("Unsupported log format")

                if record:
                    records.append(record)
                else:
                    malformed += 1

            except (ValueError, OverflowError):
                malformed += 1

    records.sort(key=lambda record: record["timestamp"])

    return records, malformed


def find_suspicious_bursts(records, group_key):

    groups = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            groups[record[group_key]].append(
                record["timestamp"]
            )

    alerts = []
    window = timedelta(minutes=TIME_WINDOW_MINUTES)

    for identifier, timestamps in groups.items():

        timestamps.sort()
        recent = deque()

        for timestamp in timestamps:

            while recent and timestamp - recent[0] > window:
                recent.popleft()

            recent.append(timestamp)

            if len(recent) >= THRESHOLD:

                alerts.append({
                    "identifier": identifier,
                    "count": len(recent),
                    "start": recent[0],
                    "end": timestamp
                })

                break

    return alerts


def analyse_logs(records):

    failed_records = [
        record for record in records
        if record["status"] == "FAILED"
    ]

    successful = sum(
        1 for record in records
        if record["status"] == "SUCCESS"
    )

    ip_counts = Counter(
        record["ip"] for record in failed_records
    )

    user_counts = Counter(
        record["username"] for record in failed_records
    )

    print("\n" + "=" * 75)
    print("LOGSENTRY SECURITY ANALYSIS")
    print("=" * 75)

    print(f"Total records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {len(failed_records)}")

    print("\nTOP 5 IP ADDRESSES")

    for ip, count in ip_counts.most_common(5):
        print(f"{ip:<20} {count} failures")

    print("\nFAILED LOGINS PER USER")

    for username, count in user_counts.most_common():
        print(f"{username:<20} {count} failures")

    ip_alerts = find_suspicious_bursts(records, "ip")
    user_alerts = find_suspicious_bursts(records, "username")

    alerts = []

    for alert in ip_alerts:
        alerts.append({
            "time": alert["end"],
            "ip": alert["identifier"],
            "user": "",
            "count": alert["count"],
            "rule_name": "IP_BRUTE_FORCE"
        })

    for alert in user_alerts:
        alerts.append({
            "time": alert["end"],
            "ip": "",
            "user": alert["identifier"],
            "count": alert["count"],
            "rule_name": "USER_BRUTE_FORCE"
        })

    print("\nDETECTION ALERTS")

    if alerts:
        for alert in alerts:
            print(
                f"[ALERT] {alert['rule_name']} | "
                f"IP: {alert['ip'] or 'N/A'} | "
                f"User: {alert['user'] or 'N/A'} | "
                f"Count: {alert['count']}"
            )
    else:
        print("No suspicious activity detected.")

    print("=" * 75)

    return alerts


def export_alerts(alerts):

    fieldnames = [
        "time", "ip", "user", "count", "rule_name"
    ]

    with open("alerts.csv", "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(
            file, fieldnames=fieldnames
        )

        writer.writeheader()

        for alert in alerts:
            row = alert.copy()
            row["time"] = row["time"].isoformat()
            writer.writerow(row)

    json_alerts = []

    for alert in alerts:
        row = alert.copy()
        row["time"] = row["time"].isoformat()
        json_alerts.append(row)

    with open("alerts.json", "w", encoding="utf-8") as file:
        json.dump(json_alerts, file, indent=4)

    print("\nReports successfully generated:")
    print("- alerts.csv")
    print("- alerts.json")


def main():

    parser = argparse.ArgumentParser(
        description="LogSentry Week 3 Security Log Analyzer"
    )

    parser.add_argument(
        "--file",
        default="sample_auth.log",
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--format",
        choices=["custom", "linux"],
        default="custom",
        help="Choose the log format"
    )

    args = parser.parse_args()

    print("=" * 75)
    print("LOGSENTRY - WEEK 3 DETECTION ENGINE")
    print("=" * 75)

    try:

        if not Path(args.file).is_file():
            print(f"ERROR: File does not exist: {args.file}")
            return

        if Path(args.file).stat().st_size == 0:
            print(f"ERROR: File is empty: {args.file}")
            return

        records, malformed = load_logs(
            args.file, args.format
        )

        if not records:
            print("ERROR: No valid authentication records found.")
            print(f"Malformed or unsupported lines: {malformed}")
            return

        print(f"\nInput file: {args.file}")
        print(f"Log format: {args.format}")
        print(f"Valid records: {len(records)}")
        print(f"Malformed lines: {malformed}")
        print(f"Detection threshold: {THRESHOLD}")
        print(f"Time window: {TIME_WINDOW_MINUTES} minutes")

        alerts = analyse_logs(records)

        export_alerts(alerts)

    except PermissionError:
        print(f"ERROR: Permission denied: {args.file}")

    except FileNotFoundError:
        print(f"ERROR: File not found: {args.file}")

    except OSError as error:
        print(f"ERROR: Unable to read file: {error}")


if __name__ == "__main__":
    main()

