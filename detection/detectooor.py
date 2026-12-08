
import json
import re
import shlex
from pathlib import Path
from datetime import datetime, timezone


# ============================================================
# EBPF SOC PROJECT - DETECTION ENGINE
# SOC-001 to SOC-005
# Persistent alert deduplication
# Precise SOC-002 benign activity exclusions
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent
EVENT_FILE = PROJECT_DIR / "logs" / "events.jsonl"
ALERT_FILE = PROJECT_DIR / "alerts" / "alerts.jsonl"

new_alerts = []
processed_keys = set()

events_examined = 0
exec_events = 0
duplicates_skipped = 0


def current_time():
    return datetime.now(timezone.utc).isoformat()


def get_command(binary):
    return Path(str(binary or "")).name.lower()


def alert_key(alert):
    """Create a stable identity for a rule alert."""
    identity = [
        alert.get("alert_id"),
        alert.get("timestamp"),
        alert.get("pid"),
        alert.get("binary"),
        alert.get("arguments"),
    ]
    return json.dumps(identity, separators=(",", ":"))


def load_existing_alerts():
    """Load previous alerts to prevent repeated detections."""
    if not ALERT_FILE.exists():
        return

    with ALERT_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                old_alert = json.loads(line)
                processed_keys.add(alert_key(old_alert))
            except json.JSONDecodeError:
                print("[WARNING] Ignoring malformed existing alert.")


def add_alert(event, alert_id, title, severity, description, mitre):
    alert = {
        "alert_id": alert_id,
        "alert_title": title,
        "severity": severity,
        "description": description,
        "mitre_attack": mitre,
        "timestamp": event.get("timestamp"),
        "hostname": event.get("hostname") or event.get("node_name"),
        "pid": event.get("pid"),
        "uid": event.get("uid"),
        "binary": event.get("binary"),
        "arguments": event.get("arguments"),
        "parent_binary": event.get("parent_binary"),
        "detection_time": current_time()
    }

    key = alert_key(alert)

    if key in processed_keys:
        global duplicates_skipped
        duplicates_skipped += 1
        return

    processed_keys.add(key)
    new_alerts.append(alert)


def is_benign_shell_activity(command, arguments_lower, parent_name):
    """
    Exclude only specifically recognized benign Kali activities.
    Both parent process and command pattern are checked where applicable.
    """

    # Debian system maintenance command
    if re.search(r"\bcommand\s+-v\s+debian-sa1\b", arguments_lower):
        return True

    # Kali desktop screen resize
    if (
        parent_name == "xautoresize"
        and command == "sh"
        and re.search(r"\bxrandr\s+-s\s+0\b", arguments_lower)
    ):
        return True

    # Expected cron daily activity
    if (
        parent_name == "cron"
        and command == "sh"
        and re.search(r"\btest\s+-x\s+/usr/sbin/anacron\b", arguments_lower)
        and re.search(r"\brun-parts\s+--report\s+/etc/cron\.daily\b", arguments_lower)
    ):
        return True

    # Expected cron hourly activity
    if (
        parent_name == "cron"
        and command == "sh"
        and re.search(
            r"\brun-parts\s+--report\s+/etc/cron\.hourly\b",
            arguments_lower
        )
    ):
        return True

    # GPG agent SSH environment configuration
    if (
        command == "sh"
        and re.search(r"\bgpgconf\s+--list-options\s+gpg-agent\b", arguments_lower)
        and re.search(r"\bsystemctl\s+--user\s+(?:set|unset)-environment\b", arguments_lower)
        and "ssh_auth_sock" in arguments_lower
    ):
        return True

    # X11 resource preprocessing
    if (
        parent_name == "xrdb"
        and command == "sh"
        and re.search(r"\bcpp\s+-p\b", arguments_lower)
        and "/etc/x11/xresources/" in arguments_lower
    ):
        return True

    # XFCE ICE authentication initialization
    if (
        parent_name == "xfce4-session"
        and command == "sh"
        and re.search(
            r"\biceauth\s+source\s+/tmp/\.xfsm-ice-",
            arguments_lower
        )
    ):
        return True

    # XFCE default skeleton file initialization
    if (
        parent_name == "xfce4-session"
        and command == "sh"
        and re.search(
            r"\bcp\s+-r?t\s+--update=none\s+/etc/skel/",
            arguments_lower
        )
    ):
        return True

    # XFCE notification service startup
    if (
        parent_name == "xfce4-session"
        and command == "sh"
        and (
            "systemctl --user start xfce4-notifyd.service" in arguments_lower
            or "xfce4/notifyd/xfce4-notifyd" in arguments_lower
        )
    ):
        return True

    return False


def detect_event(event):

    binary = str(event.get("binary") or "")
    arguments = str(event.get("arguments") or "")

    command = get_command(binary)
    full_command = (binary + " " + arguments).lower()
    arguments_lower = arguments.lower()

    parent_binary = str(event.get("parent_binary") or "").lower()
    parent_name = Path(parent_binary).name

    # ========================================================
    # SOC-001: Dangerous File Permission Changes
    # ========================================================

    dangerous_permissions = (
        r"(?<!\d)777(?!\d)",
        r"\ba\+rwx\b",
        r"\bo\+w\b",
    )

    if command == "chmod" and any(
        re.search(pattern, arguments_lower)
        for pattern in dangerous_permissions
    ):
        add_alert(
            event,
            "SOC-001",
            "Dangerous File Permission Change",
            "HIGH",
            "A chmod command appears to grant broad write permissions.",
            "T1222.002 - Linux and Mac File and Directory Permissions Modification"
        )

    # ========================================================
    # SOC-002: Suspicious Shell Command Execution
    # ========================================================

    shell_commands = {"bash", "sh", "zsh", "dash"}

    is_known_benign = is_benign_shell_activity(
        command,
        arguments_lower,
        parent_name
    )

    shell_command = re.search(
        r"(^|\s)-c(\s|$)",
        arguments_lower
    )

    if (
        command in shell_commands
        and shell_command
        and not is_known_benign
    ):
        add_alert(
            event,
            "SOC-002",
            "Shell command execution detected",
            "MEDIUM",
            "A shell was executed with the -c option to run a command string.",
            "T1059.004 - Unix Shell"
        )

    # ========================================================
    # SOC-003: Sensitive File Reference Detection
    # ========================================================

    sensitive_paths = (
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/root/.ssh",
    )

    benign_search_commands = {
        "grep", "egrep", "fgrep",
        "zgrep", "less", "more"
    }

    try:
        tokens = shlex.split(arguments)
    except ValueError:
        tokens = arguments.split()

    invoked_command = ""

    if command == "sudo":
        for token in tokens:
            token_name = Path(token).name.lower()

            if token_name in benign_search_commands:
                invoked_command = token_name
                break

    if (
        any(path in full_command for path in sensitive_paths)
        and command not in benign_search_commands
        and invoked_command not in benign_search_commands
    ):
        add_alert(
            event,
            "SOC-003",
            "Sensitive file reference detected",
            "HIGH",
            "A process command line references a sensitive system file or directory. This does not prove the file was opened.",
            "T1003 - OS Credential Dumping"
        )

    # ========================================================
    # SOC-004: Network Scanning Tool Detection
    # ========================================================

    network_tools = {
        "nmap", "masscan", "rustscan",
        "nc", "ncat", "netcat"
    }

    if command in network_tools:
        add_alert(
            event,
            "SOC-004",
            "Network scanning tool execution detected",
            "MEDIUM",
            "A network scanning or connection utility was executed. Tool execution alone does not prove scanning activity.",
            "T1046 - Network Service Discovery"
        )

    # ========================================================
    # SOC-005: Suspicious Execution from Temporary Directory
    # ========================================================

    temporary_paths = (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
    )

    if any(path in binary.lower() for path in temporary_paths):
        add_alert(
            event,
            "SOC-005",
            "Execution from temporary directory",
            "MEDIUM",
            "An executable was launched from a temporary directory. Investigate its origin and behavior.",
            "T1204.002 - Malicious File"
        )


def main():

    global events_examined, exec_events

    print("\n========== EBPF SOC DETECTION ENGINE ==========\n")

    if not EVENT_FILE.exists():
        print("[ERROR] Event file not found:", EVENT_FILE)
        return

    load_existing_alerts()

    with EVENT_FILE.open("r", encoding="utf-8") as file:
        for line in file:

            if not line.strip():
                continue

            events_examined += 1

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            event_type = event.get("event_type")

            if event_type != "process_exec":
                continue

            exec_events += 1
            detect_event(event)

    if new_alerts:
        ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

        with ALERT_FILE.open("a", encoding="utf-8") as file:
            for alert in new_alerts:
                file.write(json.dumps(alert) + "\n")

    total_alerts = len(processed_keys)

    print("Events examined         :", events_examined)
    print("Exec events             :", exec_events)
    print("New alerts generated    :", len(new_alerts))
    print("Duplicate alerts skipped:", duplicates_skipped)
    print("Total stored alerts     :", total_alerts)
    print("Alert file              :", ALERT_FILE)

    print("\n[SUCCESS] Detection completed.")
    print("===============================================\n")


if __name__ == "__main__":
    main()

