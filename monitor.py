
import subprocess
import sys
import time
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
COLLECTOR = PROJECT_DIR / "collector" / "collector.py"
DETECTOR = PROJECT_DIR / "detection" / "detectooor.py"

INTERVAL = 5


def run_command(command, description):
    print(f"\n[MONITOR] {description}", flush=True)

    subprocess.run(
        command,
        cwd=PROJECT_DIR,
        check=True
    )


def main():
    print("=" * 52)
    print("       eBPF SOC CONTINUOUS MONITOR")
    print("=" * 52)
    print(f"Collection interval: {INTERVAL} seconds")
    print("Press Ctrl+C to stop monitoring.")

    # Verify that sudo credentials are already cached.
    check = subprocess.run(
        ["sudo", "-n", "true"],
        capture_output=True
    )

    if check.returncode != 0:
        print("\n[ERROR] Sudo authentication is required.")
        print("Run this command first: sudo -v")
        sys.exit(1)

    cycle = 0

    try:
        while True:
            cycle += 1

            print(f"\n========== MONITOR CYCLE {cycle} ==========",
                  flush=True)

            # Collect only new Tetragon events.
            run_command(
                ["sudo", "-n", "python3", str(COLLECTOR)],
                "Collecting new Tetragon events"
            )

            # Run detection as the normal Kali user.
            run_command(
                ["python3", str(DETECTOR)],
                "Running SOC detection rules"
            )

            print(
                f"\n[MONITOR] Cycle {cycle} completed.",
                flush=True
            )

            print(
                f"[MONITOR] Next collection in {INTERVAL} seconds.",
                flush=True
            )

            time.sleep(INTERVAL)

    except KeyboardInterrupt:
        print("\n\n[STOPPED] Monitoring stopped by user.")

    except subprocess.CalledProcessError as error:
        print(f"\n[ERROR] A monitoring command failed: {error}")
        print("[STOPPED] Check permissions and logs.")
        sys.exit(1)


if __name__ == "__main__":
    main()

