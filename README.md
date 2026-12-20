# LogSentry – Python Authentication Log Analyzer

## Project Overview

LogSentry is a Python-based cybersecurity project designed to parse authentication logs, monitor login activities, and identify suspicious authentication patterns.

The project demonstrates how Python can support basic security monitoring and brute-force detection.

## Features

### Week 1 – Log Parsing
- Reads authentication log files.
- Extracts timestamps, usernames, IP addresses, and login statuses.
- Counts successful and failed login attempts.
- Identifies malformed log entries.

### Week 2 – Brute-Force Detection
- Counts failed login attempts per IP address.
- Counts failed login attempts per username.
- Displays the top five IP addresses with failed logins.
- Converts timestamps using Python datetime.
- Detects five or more failed attempts within a configurable two-minute window.
- Generates alerts for suspicious IP addresses and usernames.
- Uses a sliding time-window detection method.

## Technologies Used

- Python 3
- Kali Linux
- Regular Expressions
- datetime
- collections.Counter
- pytest

## Project Structure

```text
logsentry/
├── logsentry.py
├── sample_auth.log
├── README.md
└── tests/
    └── test_detection.py
```

## Installation

Clone the repository:

```bash
git clone https://github.com/adeniyioluwatobi-Cyber/logsentry-python-log-analyzer
```

Enter the project directory:

```bash
cd logsentry
```

## Usage

Run the authentication log analyzer:

```bash
python3 logsentry.py
```

## Detection Configuration

The detection settings are defined at the top of `logsentry.py`:

```python
THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
```

These values can be adjusted to change the detection sensitivity.

## Automated Testing

Install pytest if necessary:

```bash
pip install pytest
```

Run the tests:

```bash
pytest -v
```

### Test Results

Four automated tests successfully passed:

1. Five failed logins within two minutes.
2. Five failed logins spread over one hour.
3. Fewer than five failed logins.
4. Repeated failures against one username.

## Learning Outcomes

This project strengthened my understanding of:

- Authentication log analysis.
- Python programming for cybersecurity.
- Brute-force detection.
- Timestamp processing.
- Security event monitoring.
- Automated software testing.

## Disclaimer

This project uses simulated authentication logs for educational and defensive cybersecurity purposes.
