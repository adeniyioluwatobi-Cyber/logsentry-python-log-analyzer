# LogSentry – Python Security Log Analyzer

**SkillMe Cybersecurity Internship – Week 3**

LogSentry is a Python-based security log analysis tool designed to identify suspicious authentication activity and detect potential brute-force login attempts.

## Project Features

- Supports custom authentication logs.
- Supports Linux SSH authentication logs (`auth.log` style).
- Detects brute-force login activity using a sliding time window.
- Tracks suspicious IP addresses and targeted usernames.
- Configurable log format through command-line arguments.
- Exports security alerts to CSV and JSON.
- Handles missing files, empty files and malformed log entries.
- Provides readable terminal security reports.

## Detection Configuration

- Failed login threshold: 5 attempts.
- Detection window: 2 minutes.
- Detection rules:
  - `IP_BRUTE_FORCE`
  - `USER_BRUTE_FORCE`

## Requirements

- Python 3
- pytest (for automated testing)

## Usage

### Custom authentication logs

```bash
python3 logsentry.py --file sample_auth.log --format custom
```

### Linux SSH authentication logs

```bash
python3 logsentry.py --file sample_linux_auth.log --format linux
```

### Run automated tests

```bash
pytest -v
```

## Generated Reports

LogSentry generates:

- `alerts.csv` – Spreadsheet-compatible security alerts.
- `alerts.json` – Structured security alert data.

Each alert includes:

- Timestamp
- IP address
- Username
- Failed attempt count
- Detection rule name

## Testing

The project includes automated tests for:

- Brute-force attempts within two minutes.
- Failed attempts spread over a longer period.
- Login attempts below the detection threshold.
- Detection per username.

## Ethical Use

This project is intended for cybersecurity education, authorized security testing and defensive log analysis.

All sample authentication records use synthetic usernames and IP addresses. No private authentication information should be committed to the repository.

## Developer

Adeniyi Oluwatobi Olaniyi

Cybersecurity Student | Python Security Projects | Defensive Security

GitHub: https://github.com/adeniyioluwatobi-Cyber
