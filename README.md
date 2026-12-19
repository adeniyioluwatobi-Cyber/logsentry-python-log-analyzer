# LogSentry - Python Authentication Log Analyzer

## Project Overview

LogSentry is a beginner-friendly Python cybersecurity
project designed to read and analyse authentication log
files.

The tool extracts timestamps, usernames, IP addresses
and login statuses using Python regular expressions.

It also identifies malformed log entries and generates
a summary of authentication activities.

## Project Objectives

- Read authentication logs line by line.
- Extract timestamps, usernames and IP addresses.
- Identify successful and failed login attempts.
- Store parsed records in Python dictionaries.
- Detect and skip malformed log entries.
- Generate a security analysis summary.

## Technologies Used

- Kali Linux
- Python 3
- Regular Expressions (re module)
- Linux Terminal
- Git and GitHub

## Project Structure

logsentry/
|
|-- logsentry.py
|-- sample_auth.log
|-- README.md

## Sample Log Format

2026-12-19 09:15:22 username=admin ip=192.168.1.10 status=SUCCESS

2026-12-19 09:17:45 username=john ip=192.168.1.15 status=FAILED

## Features

1. Authentication log parsing.
2. Timestamp extraction.
3. Username identification.
4. IP address extraction.
5. Login status classification.
6. Malformed record detection.
7. Automated security summary.

## Test Results

Test dataset: 50 generated authentication records.

Successful logins: 23

Failed logins: 27

Malformed records tested: 3

Malformed records skipped: 3

Total lines during malformed test: 53

Valid records processed: 50

## How to Run

Clone the repository:

git clone YOUR_GITHUB_REPOSITORY_URL

Navigate into the project:

cd logsentry

Run the analyzer:

python3 logsentry.py

## Learning Outcomes

Through this project, I gained practical experience
in Python file handling, regular expressions,
data extraction, error handling and basic
authentication log analysis.

This project also introduced me to the importance
of log monitoring in Security Operations Centre
(SOC) environments.

## Ethical and Legal Statement

This project uses generated sample authentication
logs for educational purposes.

Only analyse logs from systems you own or have
explicit permission to access.

Scanning, attacking or accessing systems without
authorization may be illegal.

## Author

Adeniyi Oluwatobi Olaniyi

Cybersecurity Student | Aspiring SOC Analyst
