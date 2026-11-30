import csv
import io
from datetime import date
from flask import Flask, jsonify, render_template, request, Response
from detector import analyze_logs, send_new_email_alerts

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


def get_filtered_alerts(alerts):
    query = request.args.get("q", "").strip().lower()
    status = request.args.get("status", "ALL").strip().upper()
    selected_date = request.args.get("date", "").strip()

    filtered = alerts
    if query:
        filtered = [
            item for item in filtered
            if query in item["ip"].lower() or query in item["username"].lower()
        ]
    if status in {"SUSPICIOUS"}:
        filtered = [item for item in filtered if item["status"] == status]
    if selected_date:
        try:
            date.fromisoformat(selected_date)
            filtered = [item for item in filtered if item["time"].startswith(selected_date)]
        except ValueError:
            pass
    return filtered


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/api/dashboard")
def dashboard_data():
    try:
        data = analyze_logs()
        # Send notifications only for newly detected alert IDs. Email is optional.
        email_result = send_new_email_alerts(data["alerts"])
        filtered = get_filtered_alerts(data["alerts"])
        data["alerts"] = filtered
        data["email"] = email_result
        return jsonify(data)
    except (OSError, ValueError, KeyError) as error:
        return jsonify({"error": str(error)}), 400


@app.route("/export/alerts.csv")
def export_alerts():
    try:
        data = analyze_logs()
        alerts = get_filtered_alerts(data["alerts"])
        output = io.StringIO()
        columns = ["ip", "username", "attempts", "time", "status", "alert_id"]
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows({key: item.get(key, "") for key in columns} for item in alerts)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=security_alerts.csv"},
        )
    except (OSError, ValueError, KeyError) as error:
        return jsonify({"error": str(error)}), 400


if __name__ == "__main__":
    # Local-only development server. Do not expose this server to the public internet.
    app.run(host="127.0.0.1", port=5000, debug=False)
