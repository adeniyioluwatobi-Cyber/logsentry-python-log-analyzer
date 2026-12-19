import re

# LogSentry - Authentication Log Parser

LOG_FILE = "sample_auth.log"

# Regular expression for extracting log information
log_pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[a-zA-Z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

# Store parsed records
parsed_logs = []

# Counters
total_lines = 0
successful_logins = 0
failed_logins = 0
malformed_lines = 0

print("=" * 55)
print("             LOGSENTRY - LOG ANALYSER")
print("=" * 55)

try:
    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line in file:
            total_lines += 1

            line = line.strip()

            match = log_pattern.match(line)

            if match:
                record = match.groupdict()

                parsed_logs.append(record)

                if record["status"] == "SUCCESS":
                    successful_logins += 1

                elif record["status"] == "FAILED":
                    failed_logins += 1

                print(
                    f"[{record['status']}] "
                    f"Time: {record['timestamp']} | "
                    f"User: {record['username']} | "
                    f"IP: {record['ip']}"
                )

            else:
                malformed_lines += 1
                print(f"[SKIPPED] Malformed log: {line}")

    print("\n" + "=" * 55)
    print("             SECURITY ANALYSIS REPORT")
    print("=" * 55)

    print(f"Total log lines:       {total_lines}")
    print(f"Valid records:         {len(parsed_logs)}")
    print(f"Successful logins:     {successful_logins}")
    print(f"Failed logins:         {failed_logins}")
    print(f"Malformed lines:       {malformed_lines}")

    print("=" * 55)

except FileNotFoundError:
    print(f"ERROR: Log file '{LOG_FILE}' was not found.")

except PermissionError:
    print(f"ERROR: No permission to read '{LOG_FILE}'.")

print("\nLogSentry analysis completed.")
