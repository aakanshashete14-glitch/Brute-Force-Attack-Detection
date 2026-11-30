import csv
import hashlib
import json
import os
import smtplib
import ssl
from collections import defaultdict, deque
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "sample_logs.csv"
ALERT_FILE = BASE_DIR / "alerts.csv"
SENT_ALERTS_FILE = BASE_DIR / "sent_alerts.json"

MAX_ATTEMPTS = int(os.getenv("MAX_ATTEMPTS", "5"))
TIME_WINDOW_SECONDS = int(os.getenv("TIME_WINDOW_SECONDS", "60"))
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def load_log_rows():
    if not LOG_FILE.exists():
        raise FileNotFoundError(f"Log file not found: {LOG_FILE.name}")

    with LOG_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        required = {"timestamp", "ip", "username", "status"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError(
                "CSV must contain columns: timestamp, ip, username, status"
            )
        rows = list(reader)

    for row_number, row in enumerate(rows, start=2):
        try:
            row["_parsed_time"] = datetime.strptime(
                row["timestamp"].strip(), TIMESTAMP_FORMAT
            )
        except (ValueError, AttributeError):
            raise ValueError(
                f"Invalid timestamp on CSV row {row_number}. "
                f"Use YYYY-MM-DD HH:MM:SS."
            )
        row["ip"] = (row.get("ip") or "").strip()
        row["username"] = (row.get("username") or "").strip()
        row["status"] = (row.get("status") or "").strip().upper()

    rows.sort(key=lambda item: item["_parsed_time"])
    return rows


def make_alert_id(ip, username, timestamp):
    raw = f"{ip}|{username}|{timestamp.strftime(TIMESTAMP_FORMAT)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def save_alerts(alerts):
    columns = ["ip", "username", "attempts", "time", "status", "alert_id"]
    with ALERT_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(alerts)


def analyze_logs():
    rows = load_log_rows()
    total = len(rows)
    successful = sum(row["status"] == "SUCCESS" for row in rows)
    failed = sum(row["status"] == "FAILED" for row in rows)

    attempts_by_ip = defaultdict(deque)
    alerted_ips = set()
    alerts = []
    activity = defaultdict(lambda: {"failed": 0, "success": 0})
    recent_events = []

    for row in rows:
        ip = row["ip"]
        username = row["username"]
        status = row["status"]
        timestamp = row["_parsed_time"]
        minute = timestamp.strftime("%H:%M")

        if status == "SUCCESS":
            activity[minute]["success"] += 1
        elif status == "FAILED":
            activity[minute]["failed"] += 1
        else:
            continue

        recent_events.append({
            "timestamp": timestamp.strftime(TIMESTAMP_FORMAT),
            "ip": ip,
            "username": username,
            "status": status,
        })

        if status != "FAILED" or not ip:
            continue

        attempts = attempts_by_ip[ip]
        attempts.append(timestamp)

        while attempts and (
            timestamp - attempts[0]
        ).total_seconds() > TIME_WINDOW_SECONDS:
            attempts.popleft()

        if len(attempts) < MAX_ATTEMPTS:
            alerted_ips.discard(ip)
            continue

        # Generate one alert when this IP crosses the threshold in a burst.
        if ip not in alerted_ips:
            alert_time = timestamp.strftime(TIMESTAMP_FORMAT)
            alerts.append({
                "ip": ip,
                "username": username,
                "attempts": len(attempts),
                "time": alert_time,
                "status": "SUSPICIOUS",
                "alert_id": make_alert_id(ip, username, timestamp),
            })
            alerted_ips.add(ip)

    save_alerts(alerts)

    chart_items = sorted(activity.items())[-8:]
    chart = [
        {"time": label, "failed": values["failed"], "success": values["success"]}
        for label, values in chart_items
    ]

    return {
        "total": total,
        "successful": successful,
        "failed": failed,
        "suspicious_ips": len({item["ip"] for item in alerts}),
        "alert_total": len(alerts),
        "alerts": list(reversed(alerts)),
        "chart": chart,
        "recent_events": list(reversed(recent_events[-12:])),
        "threshold": MAX_ATTEMPTS,
        "window": TIME_WINDOW_SECONDS,
        "last_updated": datetime.now().strftime(TIMESTAMP_FORMAT),
    }


def read_sent_alert_ids():
    if not SENT_ALERTS_FILE.exists():
        return set()
    try:
        data = json.loads(SENT_ALERTS_FILE.read_text(encoding="utf-8"))
        return set(data if isinstance(data, list) else [])
    except (json.JSONDecodeError, OSError):
        return set()


def write_sent_alert_ids(sent_ids):
    SENT_ALERTS_FILE.write_text(
        json.dumps(sorted(sent_ids), indent=2), encoding="utf-8"
    )


def send_email(alert):
    """Send one alert email if SMTP environment variables are configured."""
    host = os.getenv("SMTP_HOST", "").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("ALERT_FROM", username).strip()
    recipient = os.getenv("ALERT_TO", "").strip()
    use_ssl = os.getenv("SMTP_USE_SSL", "false").lower() == "true"

    if not all([host, username, password, sender, recipient]):
        return False, "Email not configured"

    message = EmailMessage()
    message["Subject"] = f"Security alert: possible brute force from {alert['ip']}"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "A possible brute-force pattern was detected in your monitored log.\n\n"
        f"IP address: {alert['ip']}\n"
        f"Username: {alert['username']}\n"
        f"Failed attempts in window: {alert['attempts']}\n"
        f"Detected at: {alert['time']}\n"
        f"Alert ID: {alert['alert_id']}\n\n"
        "This is an educational monitoring alert. No IP was blocked."
    )

    context = ssl.create_default_context()
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=15) as server:
            server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(username, password)
            server.send_message(message)
    return True, "Email sent"


def send_new_email_alerts(alerts):
    """Email only alerts whose IDs have not already been successfully sent."""
    sent_ids = read_sent_alert_ids()
    sent_count = 0
    errors = []

    for alert in alerts:
        alert_id = alert["alert_id"]
        if alert_id in sent_ids:
            continue
        try:
            sent, message = send_email(alert)
            if sent:
                sent_ids.add(alert_id)
                sent_count += 1
        except (OSError, smtplib.SMTPException, ValueError) as error:
            errors.append(str(error))

    if sent_count:
        write_sent_alert_ids(sent_ids)

    if errors:
        return {"configured": True, "sent": sent_count, "message": errors[0]}
    configured = all(os.getenv(key, "").strip() for key in (
        "SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "ALERT_TO"
    ))
    return {
        "configured": configured,
        "sent": sent_count,
        "message": "Email notifications enabled" if configured else "Email notifications not configured",
    }
