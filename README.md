# FWAudit

### Firewall Rule Auditor

**Review Firewall Rules. Identify Security Risks. Strengthen Network Defense.**

A Python-based defensive security application developed for firewall configuration analysis and risk identification.

**Developed by:** Maisa Aslam
**Project Track:** Network Defense

---

![Python](https://img.shields.io/badge/Python-3-blue?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Interface](https://img.shields.io/badge/Interface-CLI%20%7C%20GUI-7C3AED?style=for-the-badge)
![Security](https://img.shields.io/badge/Purpose-Network%20Defense-16A34A?style=for-the-badge)

---

## Application Preview

### FWAudit Dashboard

![FWAudit Dashboard](screenshots/dashboard.png)

*Dashboard displaying audit statistics, findings and security information.*

---

## What We Are Building

FWAudit is a Firewall Rule Auditor that analyzes CSV-based firewall configurations, identifies security weaknesses, classifies risks and generates audit reports through CLI and GUI.

## Project Objectives

- Firewall rule analysis.
- Security misconfiguration detection.
- Risk identification and classification.
- Audit report generation.
- Audit history and comparison.

## Core Features

| Feature | Description |
|---|---|
| CSV Rule Analysis | Imports and analyzes firewall rules. |
| Security Checks | Detects common configuration weaknesses. |
| Risk Classification | HIGH, MEDIUM and LOW. |
| Dashboard | Displays audit statistics and findings. |
| Rule Management | Local CSV rule management. |
| Audit History | Saved audit records. |
| Compare Audits | Previous audit comparison. |
| Vulnerability Assessment | Security risk review. |

## Security Checks

- Any-to-Any Allow
- Management Port Exposure
- Potential Shadowed Rules
- Rule Order Conflict
- Duplicate Rules
- Broad Source and Destination Access
- Risky and Unrestricted Protocols
- Disabled Deny Logging
- Missing Rule Description
- Potential Unused Rules

## Report Formats

| Interface | Supported Formats |
|---|---|
| GUI | TXT, CSV, PDF, HTML |
| CLI | TXT, CSV, PDF |

## How It Works

1. **Import:** Select a firewall CSV file.
2. **Validate:** Check required input fields.
3. **Analyze:** Process firewall rules.
4. **Detect:** Run security checks.
5. **Classify:** Assign severity levels.
6. **Review:** Display findings and evidence.
7. **Report:** Generate and save audit results.

---

## Input Specifications

FWAudit accepts firewall rules in CSV format.

| Required Field | Purpose |
|---|---|
| rule_id | Rule identification |
| source | Source IP or network |
| destination | Destination IP or network |
| port | Port number |
| protocol | Network protocol |
| action | Allow or deny |
| logging | Logging status |

All required columns must be present for successful analysis.

---

## Installation and Setup

### Requirements

| Requirement | Purpose |
|---|---|
| Kali Linux | Operating environment |
| Python 3 | Runs the application |
| Git | Downloads the repository |
| Tkinter | Graphical interface |
| Python packages | Application dependencies |

### Step 1 — Install System Requirements

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-tk
```

Installs Git, Python, virtual environment support and Tkinter.

### Step 2 — Clone Repository

```bash
git clone https://github.com/cyberpromax644-ui/FWAudit-Firewall-Rule-Auditor.git
```

Downloads the FWAudit project from GitHub.

### Step 3 — Enter Project Directory

```bash
cd FWAudit-Firewall-Rule-Auditor
```

Opens the downloaded project folder.

### Step 4 — Create Virtual Environment

```bash
python3 -m venv .venv
```

Creates an isolated Python environment for project dependencies.

### Step 5 — Activate Environment

```bash
source .venv/bin/activate
```

Activates the virtual environment.

### Step 6 — Install Dependencies

```bash
pip install -r requirements.txt
```

Installs the Python packages required by FWAudit.

---

## How to Run FWAudit

### Launch Graphical Interface

```bash
python3 gui/app_professional.py
```

Opens the FWAudit dashboard.

### Dashboard

![FWAudit Dashboard](screenshots/dashboard.png)

### GUI Audit Process

1. Open **New Audit**.
2. Select a firewall CSV file.
3. Start the audit.
4. Review results in **Findings**.
5. Check security risks in **Vulnerability Assessment**.
6. Open **Reports** to view or export results.
7. Use **Audit History** to review saved audits.
8. Use **Compare Audits** to compare previous results.

### Manage Rules

Manage Rules allows users to add, edit, delete and save rules in a local CSV file.

![FWAudit Manage Rules](screenshots/manage_rules.png)

### Run CLI Audit

```bash
python3 main.py -i test_data/firewall_rules.csv -o audit_report.txt
```

Analyzes the selected CSV file and saves a text report.

### Export CSV Report

```bash
python3 main.py -i test_data/firewall_rules.csv -o audit_report.csv --format csv
```

Generates a CSV report.

### Export PDF Report

```bash
python3 main.py -i test_data/firewall_rules.csv -o audit_report.pdf --format pdf
```

Generates a PDF report.

### View CLI Options

```bash
python3 main.py --help
```

Displays available command-line options.

---

## Understanding Audit Results

| Level | Meaning |
|---|---|
| 🔴 HIGH | Important security risk |
| 🟠 MEDIUM | Potential configuration weakness |
| 🟢 LOW | Minor security or logging issue |

Each finding includes a rule ID, severity, issue description and supporting evidence.

---

## Scope and Limitations

- Supports CSV-based firewall rule analysis.
- Uses rule-based security checks.
- Does not perform live network discovery.
- Does not connect directly to firewall devices.
- Does not modify actual firewall settings.
- Findings depend on supplied configuration data.

---

## FWAudit

**Review Firewall Rules · Identify Risks · Strengthen Network Defense**

A Cyber Security project focused on:

- Firewall Configuration Review
- Network Defense
- Vulnerability Identification
- Security Risk Analysis

**Developed by:** Maisa Aslam

**Technologies:** Python 3 · Tkinter · SQLite · CSV · ReportLab
**Environment:** Kali Linux
**Project Track:** Network Defense

---

## License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for details.
