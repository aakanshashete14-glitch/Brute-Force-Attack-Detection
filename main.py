import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

MAX_ATTEMPTS = 5
TIME_WINDOW_SECONDS = 60

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "sample_logs.csv"
ALERT_FILE = BASE_DIR / "alerts.csv"
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def detect_brute_force():
    """Analyze login events and report IPs with 5+ failures in 60 seconds."""
    if not LOG_FILE.exists():
        raise FileNotFoundError(f"Log file not found: {LOG_FILE}")

    failed_attempts = defaultdict(deque)
    alerted_ips = set()
    alerts = []

    print("\n===================================")
    print(" BRUTE FORCE ATTACK DETECTOR")
    print("===================================\n")

    with LOG_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required_columns = {"timestamp", "ip", "username", "status"}

        if not reader.fieldnames or not required_columns.issubset(reader.fieldnames):
            raise ValueError(
                "CSV must contain these columns: timestamp, ip, username, status"
            )

        rows = sorted(
            reader,
            key=lambda row: datetime.strptime(
                row["timestamp"].strip(), TIMESTAMP_FORMAT
            ),
        )

    for row in rows:
        ip = row["ip"].strip()
        username = row["username"].strip()
        status = row["status"].strip().upper()
        timestamp = datetime.strptime(row["timestamp"].strip(), TIMESTAMP_FORMAT)

        if not ip:
            continue

        if status == "SUCCESS":
            print(f"[SUCCESS] Login from {ip} ({username})")
            continue

        if status != "FAILED":
            print(f"[SKIPPED] Unknown status '{status}' for {ip}")
            continue

        attempts = failed_attempts[ip]
        attempts.append(timestamp)

        while attempts and (
            timestamp - attempts[0]
        ).total_seconds() > TIME_WINDOW_SECONDS:
            attempts.popleft()

        if len(attempts) < MAX_ATTEMPTS:
            alerted_ips.discard(ip)
            print(f"[INFO] Failed login from {ip}: {len(attempts)} in window")
            continue

        if ip not in alerted_ips:
            alert = {
                "ip": ip,
                "username": username,
                "attempts": len(attempts),
                "time": timestamp.strftime(TIMESTAMP_FORMAT),
                "status": "SUSPICIOUS",
            }
            alerts.append(alert)
            alerted_ips.add(ip)

            print("\n[WARNING] POSSIBLE BRUTE FORCE ACTIVITY!")
            print(f"IP address: {ip}")
            print(f"Username: {username}")
            print(f"Failed attempts in {TIME_WINDOW_SECONDS}s: {len(attempts)}")
            print(f"Detected at: {alert['time']}")
            print("-----------------------------------")

    with ALERT_FILE.open("w", newline="", encoding="utf-8") as file:
        fieldnames = ["ip", "username", "attempts", "time", "status"]
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    print("\n===================================")
    print(" ANALYSIS COMPLETED")
    print(f"Total alerts: {len(alerts)}")
    print(f"Alert report: {ALERT_FILE.name}")
    print("===================================")


if __name__ == "__main__":
    try:
        detect_brute_force()
    except (FileNotFoundError, ValueError) as error:
        print(f"[ERROR] {error}")
