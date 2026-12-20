import re
from datetime import datetime, timedelta
from collections import Counter, defaultdict, deque

# ==========================================
# LOGSENTRY - WEEK 2 BRUTE FORCE DETECTION
# ==========================================

LOG_FILE = "sample_auth.log"

# Detection configuration
THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

# Log pattern
log_pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[a-zA-Z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log_line(line):
    match = log_pattern.match(line.strip())

    if not match:
        return None

    record = match.groupdict()

    record["timestamp"] = datetime.strptime(
        record["timestamp"],
        "%Y-%m-%d %H:%M:%S"
    )

    return record


def load_logs(filename):
    records = []
    malformed = 0

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            record = parse_log_line(line)

            if record:
                records.append(record)
            else:
                malformed += 1

    # Sort records chronologically
    records.sort(key=lambda record: record["timestamp"])

    return records, malformed


def find_suspicious_bursts(records, group_key):
    groups = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            groups[record[group_key]].append(record["timestamp"])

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

    print("\n" + "=" * 60)
    print("             LOGSENTRY SECURITY REPORT")
    print("=" * 60)

    print(f"Total records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {len(failed_records)}")

    print("\nTOP 5 IP ADDRESSES BY FAILED LOGINS")

    for ip, count in ip_counts.most_common(5):
        print(f"{ip}: {count} failures")

    print("\nFAILED LOGINS PER USER")

    for username, count in user_counts.most_common():
        print(f"{username}: {count} failures")

    print("\nBRUTE-FORCE DETECTION")

    ip_alerts = find_suspicious_bursts(records, "ip")

    if ip_alerts:
        for alert in ip_alerts:
            print("\n[ALERT] POSSIBLE BRUTE-FORCE ACTIVITY")
            print(f"IP Address: {alert['identifier']}")
            print(f"Failed Attempts: {alert['count']}")
            print(f"Start: {alert['start']}")
            print(f"End: {alert['end']}")
    else:
        print("No suspicious IP activity detected.")

    print("\nUSER ACCOUNT DETECTION")

    user_alerts = find_suspicious_bursts(
        records, "username"
    )

    if user_alerts:
        for alert in user_alerts:
            print("\n[ALERT] POSSIBLE ACCOUNT ATTACK")
            print(f"Username: {alert['identifier']}")
            print(f"Failed Attempts: {alert['count']}")
    else:
        print("No suspicious username activity detected.")

    print("\n" + "=" * 60)
    print("LogSentry analysis completed.")
    print("=" * 60)


def main():

    print("=" * 60)
    print("       LOGSENTRY - WEEK 2 DETECTION ENGINE")
    print("=" * 60)

    try:
        records, malformed = load_logs(LOG_FILE)

        print(f"\nValid records: {len(records)}")
        print(f"Malformed records: {malformed}")

        print(f"Detection threshold: {THRESHOLD}")
        print(f"Time window: {TIME_WINDOW_MINUTES} minutes")

        analyse_logs(records)

    except FileNotFoundError:
        print(f"ERROR: {LOG_FILE} was not found.")

    except PermissionError:
        print(f"ERROR: Cannot read {LOG_FILE}.")


if __name__ == "__main__":
    main()
