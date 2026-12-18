# FWAudit — Your Own Firewall Rule Auditor

**Project Track:** Network Defense  
**Developed by:** Maisa Aslam  
**Technology:** Kali Linux, Python 3, Tkinter, CSV, SQLite, ReportLab

---

## 1. Introduction

FWAudit is a Python-based Firewall Rule Auditor designed to analyze firewall configuration rules and identify common security weaknesses.

Firewalls help protect computer systems and networks by controlling incoming and outgoing network traffic. However, incorrectly configured firewall rules can create security risks.

FWAudit analyzes firewall rules from CSV files, identifies potentially risky configurations, and generates reports containing security findings and supporting evidence.

The application provides both a Command-Line Interface (CLI) and a Graphical User Interface (GUI), making firewall auditing easier to perform and understand.

## 2. Problem Statement

Firewall configurations may contain rules that unintentionally allow unrestricted access, expose management services, or reduce security monitoring.

Manually reviewing a large number of firewall rules can be time-consuming and may lead to overlooked security issues.

FWAudit addresses this problem by automatically analyzing firewall rules and highlighting potential security weaknesses.

## 3. Project Objectives

The main objectives of FWAudit are:

- Analyze firewall rules imported from CSV files.
- Identify unrestricted access permissions.
- Detect SSH and RDP management ports exposed to unrestricted sources.
- Identify potentially shadowed firewall rules.
- Detect deny rules with logging disabled.
- Assign severity levels to security findings.
- Generate detailed audit reports.
- Maintain audit history for future reference.
- Compare previous audit results.
- Provide an easy-to-use graphical interface.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Main programming language |
| Tkinter | Graphical user interface |
| CSV | Firewall rule input format |
| SQLite | Store audit history |
| ReportLab | Generate PDF reports |
| Kali Linux | Development and testing environment |
| HTML | HTML report export |

## 5. Main Features

### 5.1 Graphical User Interface

FWAudit provides a professional graphical interface developed using Tkinter.

The GUI includes:

- Dashboard
- New Audit
- Findings
- Reports
- History
- Compare
- About

The dashboard displays audit statistics, including total audits, saved reports, total rules, findings, and severity counts.

### 5.2 Firewall Rule Analysis

The tool analyzes firewall rules and checks for common security weaknesses.

**01: Any-to-Any Allow**

Detects rules that allow traffic from any source to any destination. Such rules may provide unnecessarily broad access.

**02: Unrestricted SSH and RDP Access**

Identifies rules that expose management services such as SSH (port 22) and RDP (port 3389) to unrestricted sources.

**03: Shadowed Rules**

Identifies potentially shadowed rules where an earlier matching rule may prevent a later rule from being evaluated.

**04: Deny Rules Without Logging**

Detects deny rules where logging is disabled, which can reduce visibility into blocked traffic.

### 5.3 Severity Classification

FWAudit classifies findings into three severity levels:

| Severity | Meaning |
|---|---|
| HIGH | A potentially serious firewall configuration weakness |
| MEDIUM | A configuration issue that may affect firewall rule effectiveness |
| LOW | A security monitoring or logging weakness |

### 5.4 Multiple Report Formats

FWAudit supports report generation in different formats.

| Format | Description |
|---|---|
| TXT | Readable text-based audit report |
| CSV | Structured findings suitable for spreadsheet applications |
| PDF | Formatted report for documentation |
| HTML | Report that can be opened in a web browser |

### 5.5 Audit History

The application uses SQLite to store audit history.

Users can review previously completed audits and access saved audit information without repeating the analysis.

### 5.6 Audit Comparison

The comparison feature allows users to compare two saved audits.

It helps identify changes in audit findings and observe whether security issues have appeared or disappeared between audit results.

### 5.7 Command-Line Interface

FWAudit also supports command-line execution.

Users can provide an input CSV file, select an output report format, view audit history, and compare saved audits using CLI options.

## 6. Installation and Setup

Follow these steps to prepare and run FWAudit on Kali Linux.

### Step 1: Open the Project Directory

Open the Kali Linux terminal and navigate to the project directory:

```bash
cd ~/FWAudit-Firewall-Rule-Auditor
```

### Step 2: Create a Virtual Environment

```bash
python3 -m venv .venv
```

### Step 3: Activate the Virtual Environment

```bash
source .venv/bin/activate
```

### Step 4: Install Required Dependencies

```bash
pip install -r requirements.txt
```

This installs the required Python packages for the project.

### Step 5: Verify the Project

Run the following command to check the command-line options:

```bash
python3 main.py --help
```

The available CLI options should be displayed.

## 7. How to Launch FWAudit

FWAudit can be launched using either its graphical interface or command-line interface.

### 7.1 Launching the GUI

Run:

```bash
python3 gui/app_professional.py
```

The FWAudit graphical application will open.

### 7.2 Launching the CLI

Run the following command:

```bash
python3 main.py -i test_data/firewall_rules.csv
```

The tool will analyze the supplied CSV file and generate an audit report.

## 8. How to Use the Graphical Interface

Follow these steps to perform an audit.

**Step 1: Open the Application**

Launch FWAudit using:

```bash
python3 gui/app_professional.py
```

**Step 2: Open New Audit**

Select the New Audit option from the sidebar.

**Step 3: Select the CSV File**

Choose the firewall rules CSV file that you want to analyze.

**Step 4: Start the Audit**

Run the audit to analyze the imported firewall rules.

**Step 5: Review Findings**

View the detected security issues and their severity levels.

**Step 6: Export the Report**

Use the report export options to save the audit results in the available formats.

**Step 7: Review Audit History**

Open the History section to view previously saved audits.

**Step 8: Compare Audits**

Use the Compare section to compare two saved audit results.

## 9. Input File Structure

FWAudit accepts firewall rules in CSV format.

The input file uses the following fields:

| Field | Description |
|---|---|
| rule_id | Unique firewall rule identifier |
| source | Source IP address or network |
| destination | Destination IP address or network |
| port | Port number or port range |
| protocol | Network protocol |
| action | Allow or deny action |
| logging | Logging status |

### Sample CSV Data

```csv
rule_id,source,destination,port,protocol,action,logging
1,any,any,any,any,allow,enabled
2,any,192.168.1.10,22,tcp,allow,enabled
3,192.168.1.0/24,any,80,tcp,allow,enabled
4,any,any,any,any,deny,disabled
```

The tool reads the CSV data and analyzes the rules according to its security checks.

## 10. Practical Demonstration

During practical testing, a sample firewall rules CSV file was imported into FWAudit.

The application processed the rules and displayed the detected findings with their severity levels and supporting evidence.

The generated reports were saved for further review.

The GUI also provided access to saved audit history and comparison functionality.

### Demonstration Screenshots

The following screenshots should be added to document the practical implementation:

1. FWAudit Dashboard
2. New Audit Interface
3. Firewall CSV Selection
4. Audit Findings
5. Reports Section
6. Audit History
7. Audit Comparison
8. About Section
9. CLI Execution
10. Generated PDF Report

## 11. Testing and Results

FWAudit was tested using different firewall rule scenarios.

### Automated Testing

The automated test suite contains 14 tests.

The following command was used:

```bash
python -m unittest discover -s tests -v
```

**Test Result:** All 14 tests passed successfully.

### Manual Testing

| Test Case | Expected Result |
|---|---|
| Any-to-Any Allow Rule | HIGH finding |
| Unrestricted SSH Access | HIGH finding |
| Unrestricted RDP Access | HIGH finding |
| Shadowed Firewall Rule | MEDIUM finding |
| Deny Rule Without Logging | LOW finding |
| Clean Firewall Configuration | No security findings |

The test results confirmed that the core firewall rule analysis checks were working as expected.

## 12. Project Limitations

The current version of FWAudit has the following limitations:

- The primary input format is CSV.
- The tool analyzes imported firewall rules rather than monitoring live network traffic.
- Findings depend on the information provided in the input file.
- The tool identifies potential configuration weaknesses and does not automatically modify firewall rules.
- The results should be reviewed by a network security professional before making configuration changes.

## 13. Defensive Security Recommendations

Based on the findings generated by FWAudit, the following defensive recommendations can improve firewall security:

- Avoid unnecessarily broad allow rules.
- Restrict SSH and RDP access to trusted sources.
- Review firewall rule order and remove unnecessary shadowed rules.
- Enable logging for deny rules where appropriate.
- Regularly audit firewall configurations.
- Maintain records of previous audits.
- Review changes in firewall policies before deployment.

## 14. Responsible Use

FWAudit is developed for educational purposes, defensive security analysis, and authorized firewall configuration auditing.

Users should only analyze firewall configurations they own or have permission to review.

The tool is intended to support security assessment and improve firewall policy management.

## 15. Conclusion

FWAudit demonstrates how Python can be used to develop a practical defensive security tool for firewall rule auditing.

It helps identify common firewall configuration weaknesses, classify security findings, generate reports, maintain audit history, and compare previous audit results.

The project combines Python programming, GUI development, CSV processing, SQLite database management, and report generation into one application.

FWAudit provides a foundation for understanding firewall security and improving network defense practices.
