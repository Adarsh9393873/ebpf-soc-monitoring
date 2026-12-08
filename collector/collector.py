
import json
import os
import socket
from pathlib import Path

SOURCE_LOG = Path("/var/log/tetragon/tetragon.log")
PROJECT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_LOG = PROJECT_DIR / "logs" / "events.jsonl"
STATE_FILE = PROJECT_DIR / "logs" / "collector_state.json"

HOSTNAME = socket.gethostname()


def normalize_event(event):
    event_type = None
    event_data = None

    if "process_exec" in event:
        event_type = "process_exec"
        event_data = event["process_exec"]
    elif "process_exit" in event:
        event_type = "process_exit"
        event_data = event["process_exit"]
    else:
        return None

    process = event_data.get("process", {})
    parent = event_data.get("parent", {})

    node_name = event.get("node_name")

    return {
        "event_type": event_type,
        "timestamp": event.get("time") or process.get("start_time"),
        "hostname": node_name or HOSTNAME,
        "node_name": node_name,
        "pid": process.get("pid"),
        "uid": process.get("uid"),
        "binary": process.get("binary"),
        "arguments": process.get("arguments", ""),
        "cwd": process.get("cwd"),
        "flags": process.get("flags"),
        "start_time": process.get("start_time"),
        "auid": process.get("auid"),
        "parent_pid": parent.get("pid"),
        "parent_binary": parent.get("binary"),
        "parent_arguments": parent.get("arguments", ""),
        "parent_exec_id": process.get("parent_exec_id"),
        "raw_event": event
    }


def save_state(state):
    temp_file = STATE_FILE.with_suffix(".tmp")

    with temp_file.open("w", encoding="utf-8") as file:
        json.dump(state, file, indent=2)

    os.replace(temp_file, STATE_FILE)

    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")

    if uid and gid:
        os.chown(STATE_FILE, int(uid), int(gid))


def main():
    if not SOURCE_LOG.exists():
        print(f"[ERROR] Source log not found: {SOURCE_LOG}")
        return

    OUTPUT_LOG.parent.mkdir(parents=True, exist_ok=True)

    source_stat = SOURCE_LOG.stat()
    current_identity = {
        "device": source_stat.st_dev,
        "inode": source_stat.st_ino
    }

    if not STATE_FILE.exists():
        state = {
            **current_identity,
            "offset": source_stat.st_size
        }
        save_state(state)

        print("[BASELINE] Existing Tetragon log recorded.")
        print(f"[INFO] Starting from byte position: {source_stat.st_size}")
        print("[INFO] Only future events will be collected.")
        return

    with STATE_FILE.open("r", encoding="utf-8") as file:
        state = json.load(file)

    offset = state.get("offset", 0)

    if (
        state.get("device") != source_stat.st_dev
        or state.get("inode") != source_stat.st_ino
        or source_stat.st_size < offset
    ):
        print("[INFO] Log rotation or truncation detected.")
        offset = 0

    total = 0
    collected = 0
    skipped = 0

    with SOURCE_LOG.open("rb") as source:
        source.seek(offset)
        new_data = source.read()

    last_newline = new_data.rfind(b"\n")

    if last_newline == -1:
        print("[INFO] No complete new event lines yet.")
        return

    complete_data = new_data[:last_newline + 1]
    new_offset = offset + len(complete_data)

    with OUTPUT_LOG.open("a", encoding="utf-8") as output:
        for raw_line in complete_data.splitlines():
            line = raw_line.replace(b"\x00", b"").strip()

            if not line:
                continue

            total += 1

            try:
                event = json.loads(line.decode("utf-8"))
                normalized = normalize_event(event)

                if normalized is None:
                    skipped += 1
                    continue

                output.write(json.dumps(normalized) + "\n")
                collected += 1

            except (UnicodeDecodeError, json.JSONDecodeError):
                skipped += 1

    state = {
        **current_identity,
        "offset": new_offset
    }
    save_state(state)

    print("\n========== INCREMENTAL COLLECTION ==========")
    print(f"Hostname            : {HOSTNAME}")
    print(f"New lines processed : {total}")
    print(f"Events collected    : {collected}")
    print(f"Lines skipped       : {skipped}")
    print(f"New byte position   : {new_offset}")
    print(f"Output file         : {OUTPUT_LOG}")
    print("[SUCCESS] Incremental collection completed.")
    print("============================================")


if __name__ == "__main__":
    main()
