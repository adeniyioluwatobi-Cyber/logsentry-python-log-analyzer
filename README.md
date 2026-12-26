# 🛡️ LogSentry – Python Security Log Analyzer & Dashboard

**A Python-based cybersecurity monitoring tool for authentication log analysis, brute-force detection and security incident investigation.**

## 📌 Project Overview

LogSentry is an educational cybersecurity project developed to analyse authentication logs, identify suspicious login behaviour and generate security alerts.

The project includes a command-line detection engine and an interactive Streamlit dashboard that helps users visualise authentication activity and investigate potential brute-force attacks.

## 🚀 Features

### Log Analysis
- Parse custom authentication logs.
- Support Linux SSH authentication logs.
- Identify successful and failed login attempts.
- Detect malformed log entries.

### Brute-Force Detection
- Detect suspicious login attempts using a sliding time window.
- Default threshold: 5 failed attempts within 2 minutes.
- Monitor suspicious activity by IP address and username.
- Identify frequently targeted accounts.

### Alert Reporting
- Generate security alerts.
- Export alerts in CSV format.
- Export alerts in JSON format.

### Security Dashboard
- Upload authentication log files.
- Display total, successful and failed logins.
- Visualise failed login activity over time.
- Display flagged IP addresses and usernames.
- Analyse login activity using charts.

### Incident Investigation
- Document suspicious authentication activity.
- Establish incident timelines.
- Identify potential security risks.
- Recommend defensive security measures.

## 🛠️ Technologies Used

- Python
- Streamlit
- Pandas
- Matplotlib
- Pytest
- Linux / Kali Linux
- Git and GitHub

## 📂 Project Structure

```text
logsentry/
│
├── app.py
├── logsentry.py
├── README.md
├── INCIDENT.md
├── requirements.txt
├── .gitignore
│
├── sample_auth.log
├── sample_linux_auth.log
│
├── alerts.csv
├── alerts.json
│
└── tests/
    └── test_detection.py
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/adeniyioluwatobi-Cyber/logsentry-python-log-analyzer.git
```

### 2. Enter the project directory

```bash
cd logsentry-python-log-analyzer
```

### 3. Create a virtual environment

```bash
python3 -m venv .venv
```

### 4. Activate the environment

```bash
source .venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

## ▶️ Running LogSentry

### Command-line analysis

Analyse a custom authentication log:

```bash
python logsentry.py --file sample_auth.log --format custom
```

Analyse Linux SSH authentication logs:

```bash
python logsentry.py --file sample_linux_auth.log --format linux
```

### Launch the security dashboard

```bash
streamlit run app.py
```

Open the local URL provided by Streamlit in your browser.

Upload an authentication log and select its corresponding format to begin analysis.

## 🧪 Running Tests

Run the automated detection tests:

```bash
pytest -v
```

The existing test suite checks:
- Brute-force detection within the configured time window.
- Failed attempts spread over a longer period.
- Login activity below the detection threshold.
- Detection by username.

## 📊 Sample Detection Results

Analysis of the supplied custom authentication log produced:

| Metric | Result |
|---|---:|
| Total authentication records | 55 |
| Successful logins | 23 |
| Failed logins | 32 |
| Flagged IP addresses | 1 |
| Malformed records | 0 |

A brute-force alert was generated for `192.168.1.200`, which produced five failed login attempts within the configured two-minute window.


## 📄 Incident Report

See [INCIDENT.md](INCIDENT.md) for the investigation summary, incident timeline, findings, potential impact and recommended defensive measures.

## 🔐 Ethical Considerations

LogSentry is developed strictly for educational and defensive cybersecurity purposes.

The supplied authentication logs are sample data. Always obtain appropriate authorisation before analysing real authentication logs or monitoring systems.

## 👨‍💻 Author

**Adeniyi Oluwatobi Olaniyi**

Cybersecurity Student | Aspiring SOC Analyst | Python Security Projects

GitHub: [adeniyioluwatobi-Cyber](https://github.com/adeniyioluwatobi-Cyber)

---

**Project:** SkillMe Remote Cybersecurity Internship – Week 4

**LogSentry: Turning authentication logs into actionable security insights.**
## Application Screenshots

### Security Dashboard
![Security Dashboard](dashboard-custom.png)

### Login Activity
![Login Activity](login-activity.png)

### Security Alerts
![Security Alerts](security-alerts.png)
