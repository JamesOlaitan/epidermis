"""Feed requested biometric events to a simulator during the interactive UI suite."""
import json
from pathlib import Path
import subprocess
import sys
import time


def wait_for_request(log, marker):
    deadline = time.monotonic() + 180
    while not log.exists() or marker not in log.read_text(errors="replace"):
        if time.monotonic() >= deadline:
            raise SystemExit(f"Test did not request {marker}; inspect {log}")
        time.sleep(0.5)


def main():
    simulator_id, log_path = sys.argv[1:]
    devices = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "--json"]))
    if not any(device["udid"] == simulator_id for group in devices["devices"].values() for device in group):
        raise SystemExit("Biometric input is allowed only for an available Simulator UDID")
    for marker, result in [
        ("EPIDERMIS_BIOMETRIC_UNLOCK_READY", "--success"),
        ("EPIDERMIS_BIOMETRIC_RECOVERY_READY", "--success"),
        ("EPIDERMIS_BIOMETRIC_FAILURE_READY", "--failure"),
    ]:
        wait_for_request(Path(log_path), marker)
        time.sleep(1)
        subprocess.run(["xcrun", "devicectl", "device", "simulate", "biometrics", "--device", simulator_id, result], check=True)
        print(f"{marker}: {result}", flush=True)


if __name__ == "__main__":
    main()
