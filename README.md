# eBPF-Based SOC Monitoring & Threat Detection Dashboard

A lightweight Linux-based Security Operations Center (SOC) monitoring project that uses **eBPF and Tetragon** to collect process activity, analyze security events, identify suspicious execution patterns, and display alerts through a Flask-based dashboard.

## Project Overview

This project demonstrates a host-based security monitoring pipeline on Kali Linux.

Tetragon collects Linux process events. A Python collector normalizes and stores the events, while a custom detection engine evaluates process execution activity against five security rules. Detected alerts are stored and presented through a web-based SOC dashboard.

## Architecture

```text
Linux System Activity
        |
        v
Tetragon + eBPF
        |
        v
Python Event Collector
        |
        v
Normalized Events (JSONL)
        |
        v
Python Detection Engine
        |
        v
SOC-001 to SOC-005
        |
        v
Security Alerts (JSONL)
        |
        v
Flask SOC Dashboard
        |
        v
Alert Monitoring & Investigation
```

## Key Features

- Linux process execution monitoring
- Tetragon-based event collection
- Incremental event collection
- Process and parent-process information
- Custom Python detection engine
- HIGH and MEDIUM severity classification
- Persistent alert storage and duplicate prevention
- Alert activity visualization
- Detection rule distribution
- Alert investigation guidance
- Continuous monitoring at five-second intervals

## Detection Rules

| Rule ID | Detection Rule | Severity |
|---|---|---|
| SOC-001 | Dangerous File Permission Changes | HIGH |
| SOC-002 | Suspicious Shell Command Execution | MEDIUM |
| SOC-003 | Sensitive File Reference Detection | HIGH |
| SOC-004 | Network Scanning Tool Detection | MEDIUM |
| SOC-005 | Suspicious Execution from Temporary Directory | MEDIUM |

### SOC-001: Dangerous File Permission Changes

Identifies `chmod` commands that use potentially dangerous permission patterns such as `777`, `a+rwx`, and `o+w`.

MITRE ATT&CK: T1222.002

### SOC-002: Suspicious Shell Command Execution

Detects shell execution using the `-c` option to execute command strings through shells such as Bash, sh, Zsh, and Dash.

MITRE ATT&CK: T1059.004

### SOC-003: Sensitive File Reference Detection

Identifies process command lines referencing sensitive paths, including `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, and `/root/.ssh`.

A command-line reference does not prove that the file was successfully opened.

MITRE ATT&CK: T1003

### SOC-004: Network Scanning Tool Detection

Identifies execution of known network utilities such as Nmap, Masscan, Rustscan, Netcat, and Ncat.

Tool execution alone does not confirm that scanning occurred.

MITRE ATT&CK: T1046

### SOC-005: Suspicious Execution from Temporary Directory

Detects executable processes launched from temporary locations such as `/tmp/`, `/var/tmp/`, and `/dev/shm/`.

MITRE ATT&CK: T1204.002

## Technology Stack

- **Operating System:** Kali Linux
- **Kernel Monitoring:** eBPF
- **Event Collection:** Tetragon
- **Programming Language:** Python
- **Backend:** Flask
- **Frontend:** HTML, CSS, JavaScript
- **Data Storage:** JSONL

## Project Structure

```text
ebpf-soc/
│
├── collector/
│   └── collector.py
│
├── detection/
│   └── detectooor.py
│
├── reports/
│   ├── investigation_report.py
│   └── investigation_report.txt
│
├── static/
│   ├── style.css
│   └── stylee.css
│
├── templates/
│   ├── index.html
│   └── indexx.html
│
├── app.py
├── appp.py
├── monitor.py
└── .gitignore
```

## Installation and Execution

### Prerequisites

- Kali Linux or a compatible Linux environment
- Tetragon installed and configured
- Python 3
- Flask
- Appropriate permissions to read Tetragon logs

### 1. Clone the repository

```bash
git clone https://github.com/Adarsh9393873/ebpf-soc-monitoring.git
cd ebpf-soc-monitoring
```

### 2. Install Flask

```bash
python3 -m pip install flask
```

### 3. Start Tetragon

Ensure the Tetragon service is installed and running:

```bash
sudo systemctl enable --now tetragon
sudo systemctl status tetragon
```

### 4. Start continuous monitoring

Authenticate sudo first:

```bash
sudo -v
```

Then run:

```bash
python3 monitor.py
```

The monitor executes the collector and detection engine every five seconds.

### 5. Start the dashboard

Open another terminal:

```bash
cd ebpf-soc-monitoring
python3 appp.py
```

Open the dashboard:

```text
http://127.0.0.1:5000
```

## Monitoring and Detection Scope

The current implementation processes Tetragon `process_exec` events for its five detection rules. The collector also normalizes `process_exit` events, but the current detection engine evaluates only `process_exec`.

This project does not currently provide complete visibility into every shell built-in, internal process operation, file access, or network connection. Sensitive file references and network tool execution are command-line indicators, not proof of successful access or malicious activity.

## Future Enhancements

- Expanded file activity monitoring
- Network connection monitoring
- Additional behavioral detection rules
- Process-chain correlation
- Expanded MITRE ATT&CK coverage
- Improved false-positive reduction
- Enhanced alert investigation and reporting

## Learning Outcomes

Through this project, I gained practical experience in:

- Linux security monitoring
- eBPF-based observability
- Tetragon event collection
- Python-based detection engineering
- Security alert analysis
- SOC dashboard development
- Threat detection and investigation

## Author

**Adarsh B S**

GitHub: https://github.com/Adarsh9393873

---

*This is an educational cybersecurity project developed for hands-on learning and experimentation with Linux security monitoring and threat detection.*
