
import json
from collections import Counter
from pathlib import Path
from datetime import datetime

ALERT_FILE = Path("alerts/alerts.jsonl")
REPORT_DIR = Path("reports")
REPORT_FILE = REPORT_DIR / "investigation_report.txt"


def load_alerts():
    alerts = []

    if not ALERT_FILE.exists():
        print("[ERROR] Alert file not found.")
        return alerts

    with ALERT_FILE.open("r") as file:
        for line_number, line in enumerate(file, 1):
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[WARNING] Skipping invalid line {line_number}")

    return alerts


def investigation_recommendation(alert):
    rule = alert.get("alert_id")

    recommendations = {
        "SOC-001": [
            "Verify whether the permission change was authorized.",
            "Inspect the affected file permissions.",
            "Restore secure permissions if unauthorized."
        ],
        "SOC-002": [
            "Review the executed shell command.",
            "Inspect the parent process and command context.",
            "Determine whether the execution was expected."
        ],
        "SOC-003": [
            "Verify whether the sensitive path was accessed.",
            "Review file access and authentication logs.",
            "Investigate possible credential exposure."
        ],
        "SOC-004": [
            "Verify whether network discovery was authorized.",
            "Review the command arguments and network activity.",
            "Identify the target systems if a scan occurred."
        ],
        "SOC-005": [
            "Verify the executable's origin and integrity.",
            "Inspect file ownership and permissions.",
            "Investigate whether temporary-directory execution was legitimate."
        ]
    }

    return recommendations.get(rule, [
        "Review the process and surrounding system activity."
    ])


def generate_report(alerts):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    high_count = sum(
        1 for alert in alerts
        if alert.get("severity") == "HIGH"
    )

    medium_count = sum(
        1 for alert in alerts
        if alert.get("severity") == "MEDIUM"
    )

    rule_counts = Counter(
        alert.get("alert_id", "UNKNOWN")
        for alert in alerts
    )

    with REPORT_FILE.open("w") as report:
        report.write("=" * 65 + "\n")
        report.write("             eBPF SOC INVESTIGATION REPORT\n")
        report.write("=" * 65 + "\n")

        report.write(
            f"Report generated: {datetime.now().astimezone().isoformat()}\n"
        )

        report.write(f"Total alerts: {len(alerts)}\n")
        report.write(f"HIGH severity: {high_count}\n")
        report.write(f"MEDIUM severity: {medium_count}\n")

        report.write("\nALERT DISTRIBUTION\n")
        report.write("-" * 65 + "\n")

        for rule, count in sorted(rule_counts.items()):
            report.write(f"{rule}: {count}\n")

        report.write("\nDETAILED ALERT INVESTIGATION\n")
        report.write("=" * 65 + "\n")

        for index, alert in enumerate(alerts, 1):
            report.write(f"\nALERT #{index}\n")
            report.write("-" * 65 + "\n")

            fields = [
                ("Alert ID", "alert_id"),
                ("Title", "alert_title"),
                ("Severity", "severity"),
                ("Description", "description"),
                ("Event timestamp", "timestamp"),
                ("Hostname", "hostname"),
                ("Process ID", "pid"),
                ("User ID", "uid"),
                ("Executable", "binary"),
                ("Arguments", "arguments"),
                ("Parent process", "parent_binary"),
                ("MITRE ATT&CK", "mitre_attack"),
                ("Detection time", "detection_time")
            ]

            for label, key in fields:
                report.write(
                    f"{label}: {alert.get(key) or 'Not available'}\n"
                )

            report.write("\nInvestigation recommendations:\n")

            for recommendation in investigation_recommendation(alert):
                report.write(f"  - {recommendation}\n")

        report.write("\n" + "=" * 65 + "\n")
        report.write("             END OF INVESTIGATION REPORT\n")
        report.write("=" * 65 + "\n")

    print("\n========== REPORT SUMMARY ==========")
    print("Total alerts :", len(alerts))
    print("HIGH alerts  :", high_count)
    print("MEDIUM alerts:", medium_count)
    print("Report saved :", REPORT_FILE.resolve())
    print("[SUCCESS] Investigation report generated.")
    print("====================================")


if __name__ == "__main__":
    alerts = load_alerts()

    if alerts:
        generate_report(alerts)
    else:
        print("[INFO] No alerts available for investigation.")
