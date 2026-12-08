
import json
from pathlib import Path
from collections import Counter

from flask import Flask, render_template, jsonify

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
ALERT_FILE = BASE_DIR / "alerts" / "alerts.jsonl"
REPORT_FILE = BASE_DIR / "reports" / "investigation_report.txt"


def load_alerts():
    alerts = []

    if not ALERT_FILE.exists():
        return alerts

    with ALERT_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                alert = json.loads(line)
                if isinstance(alert, dict):
                    alerts.append(alert)
            except json.JSONDecodeError:
                continue

    return alerts


@app.route("/")
def dashboard():
    alerts = load_alerts()

    high_count = sum(
        alert.get("severity") == "HIGH" for alert in alerts
    )

    medium_count = sum(
        alert.get("severity") == "MEDIUM" for alert in alerts
    )

    rule_counts = Counter(
        alert.get("alert_id", "UNKNOWN") for alert in alerts
    )

    return render_template(
        "index.html",
        total=len(alerts),
        high=high_count,
        medium=medium_count,
        rules=dict(sorted(rule_counts.items())),
        alerts=list(reversed(alerts))
    )


@app.route("/api/alerts")
def api_alerts():
    return jsonify(load_alerts())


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
