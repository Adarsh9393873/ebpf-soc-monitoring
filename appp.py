
import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

from flask import Flask, render_template, jsonify

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
ALERT_FILE = BASE_DIR / "alerts" / "alerts.jsonl"
REPORT_FILE = BASE_DIR / "reports" / "investigation_report.txt"


INVESTIGATION_GUIDANCE = {
    "SOC-001": [
        "Check which user executed the chmod command.",
        "Inspect the target file or directory permissions.",
        "Verify whether the permission change was authorized.",
        "Review related process execution events."
    ],
    "SOC-002": [
        "Inspect the complete shell command and its arguments.",
        "Identify the parent process that launched the shell.",
        "Check whether the command was expected administrative activity.",
        "Review nearby process execution events."
    ],
    "SOC-003": [
        "Identify the process that referenced the sensitive path.",
        "Check whether access was successful using relevant audit logs.",
        "Review the process parent and executing user.",
        "Investigate possible credential-access activity."
    ],
    "SOC-004": [
        "Identify the network reconnaissance tool and its arguments.",
        "Determine whether the activity was authorized.",
        "Review network connection logs for related activity.",
        "Check the target scope before concluding that scanning occurred."
    ],
    "SOC-005": [
        "Inspect the executable path and file ownership.",
        "Verify the file's origin and integrity.",
        "Review the process parent and execution arguments.",
        "Determine whether execution from the temporary directory was expected."
    ]
}


def load_alerts():
    alerts = []

    if not ALERT_FILE.exists():
        return alerts

    with ALERT_FILE.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            try:
                alert = json.loads(line)

                if isinstance(alert, dict):
                    alerts.append(alert)

            except json.JSONDecodeError:
                print(
                    f"[WARNING] Invalid JSON at line {line_number}"
                )
                continue

    return alerts


def parse_timestamp(alert):
    timestamp = alert.get("timestamp")

    if not timestamp:
        return datetime.min.replace(tzinfo=timezone.utc)

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except (ValueError, TypeError, AttributeError):
        return datetime.min.replace(tzinfo=timezone.utc)


def enrich_alerts(alerts):
    enriched_alerts = []

    for index, alert in enumerate(alerts):
        item = dict(alert)

        # Preserve original JSONL position for investigation lookup.
        item["record_index"] = index

        item["investigation_steps"] = INVESTIGATION_GUIDANCE.get(
            item.get("alert_id"),
            ["Review the event details and related logs."]
        )

        enriched_alerts.append(item)

    # Newest event timestamp first.
    enriched_alerts.sort(
        key=parse_timestamp,
        reverse=True
    )

    return enriched_alerts


@app.route("/")
def dashboard():
    alerts = load_alerts()

    high_count = sum(
        alert.get("severity") == "HIGH"
        for alert in alerts
    )

    medium_count = sum(
        alert.get("severity") == "MEDIUM"
        for alert in alerts
    )

    rule_counts = Counter(
        alert.get("alert_id", "UNKNOWN")
        for alert in alerts
    )

    enriched_alerts = enrich_alerts(alerts)

    return render_template(
        "index.html",
        total=len(alerts),
        high=high_count,
        medium=medium_count,
        rules=dict(sorted(rule_counts.items())),
        alerts=enriched_alerts
    )


@app.route("/api/alerts")
def api_alerts():
    alerts = load_alerts()

    # Attach original indexes and sort newest first.
    enriched_alerts = enrich_alerts(alerts)

    return jsonify(enriched_alerts)


@app.route("/api/alerts/<int:record_index>")
def alert_details(record_index):
    alerts = load_alerts()

    if record_index < 0 or record_index >= len(alerts):
        return jsonify({
            "error": "Alert not found"
        }), 404

    alert = dict(alerts[record_index])

    alert["record_index"] = record_index

    alert["investigation_steps"] = INVESTIGATION_GUIDANCE.get(
        alert.get("alert_id"),
        ["Review the event details and related logs."]
    )

    return jsonify(alert)


@app.route("/report")
def investigation_report():
    if not REPORT_FILE.exists():
        return "Investigation report not generated yet.", 404

    return REPORT_FILE.read_text(encoding="utf-8"), 200, {
        "Content-Type": "text/plain; charset=utf-8"
    }


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

