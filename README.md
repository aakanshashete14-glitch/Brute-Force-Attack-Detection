# SecureWatch - Brute Force Detection System V3

A local Flask cybersecurity learning project that analyzes authentication CSV logs, detects repeated failed logins, displays a monitoring dashboard, supports searching/filtering, exports CSV alerts, and can optionally send email notifications.

## Features
- Re-reads the configured CSV log every 5 seconds while the dashboard is open.
- Detects 5 or more failed attempts from the same IP within 60 seconds.
- Dashboard cards, activity chart, recent events, and alert table.
- Search alerts by IP or username.
- Filter alerts by status and date.
- Export the currently filtered alerts as a CSV file.
- Optional SMTP email alerts, sent once per alert ID after successful delivery.

## Requirements
- Python 3.9 or newer
- Flask (installed from requirements.txt)
- No other third-party packages

## Setup in VS Code (Windows)
1. Extract `Brute_Force_Detection_V3.zip`.
2. In VS Code, choose **File > Open Folder** and open `Brute_Force_Detection_V3`.
3. Open **Terminal > New Terminal**.
4. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

5. Start the application:

   ```powershell
   python app.py
   ```

6. Open `http://127.0.0.1:5000` in your browser.
7. Keep the terminal running while you use the dashboard. Press `Ctrl+C` to stop it.

## Live log monitoring
The dashboard polls the API every 5 seconds. The API re-reads `sample_logs.csv` each time. To test this, append a new CSV row and save the file. Use the exact format:

```csv
2026-11-30 10:02:00,192.168.1.55,admin,FAILED
```

For a test alert, add five FAILED rows from the same IP within a 60-second period. Use timestamps later than the existing sample data. Refresh should show the new counts and alert.

This is file polling, not packet capture or OS-level event subscription. The application only sees events written to the CSV file.

## Detection configuration
In `detector.py`:
- `MAX_ATTEMPTS = 5`
- `TIME_WINDOW_SECONDS = 60`

These can also be overridden with environment variables of the same names.

## Optional email notifications
Email is disabled until you configure SMTP settings. Never put your email password or app password in source code or commit it to GitHub.

In PowerShell, set environment variables in the same terminal before starting Flask. Example placeholders:

```powershell
$env:SMTP_HOST = "smtp.example.com"
$env:SMTP_PORT = "587"
$env:SMTP_USERNAME = "your-sender@example.com"
$env:SMTP_PASSWORD = "your-app-password"
$env:ALERT_FROM = "your-sender@example.com"
$env:ALERT_TO = "your-recipient@example.com"
$env:SMTP_USE_SSL = "false"
python app.py
```

For a provider that requires implicit SSL, use its SMTP SSL host/port and set `SMTP_USE_SSL` to `true`. Provider-specific server details and app-password requirements vary. Do not use your normal account password if your provider requires an app password.

Email delivery is attempted for alert IDs not already recorded in `sent_alerts.json`. If delivery succeeds, the ID is saved to avoid repeated emails on each refresh. If you want to retest email delivery for an existing alert, stop the app and remove that alert ID from `sent_alerts.json` (or back up and remove the file), then restart.

## Files
- `app.py`: Flask routes and API.
- `detector.py`: CSV analysis, detection logic, alert storage and optional email.
- `sample_logs.csv`: fictional sample authentication events.
- `alerts.csv`: generated alert report.
- `sent_alerts.json`: IDs of alerts successfully emailed.
- `templates/index.html`: dashboard structure.
- `static/style.css`: dashboard styling.
- `static/script.js`: polling, chart, search, filters and table rendering.

## Safety and limitations
This is an educational local prototype. It does not block IP addresses, stop login attempts, capture network packets, or provide production-grade incident response. Use only logs from systems you own or are authorized to monitor. Keep the Flask development server bound to localhost. Do not expose it directly to the internet. Keep SMTP credentials private and out of version control.
