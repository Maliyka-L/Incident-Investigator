import os
from datetime import datetime, timezone
from html import escape

from reports.markdown_report import get_alert_details


CSS = """
body {
    font-family: Arial, Helvetica, sans-serif;
    background: #f4f6f8;
    color: #1f2933;
    margin: 0;
    padding: 32px;
}

h1 {
    margin: 0 0 4px 0;
}

.generated {
    color: #616e7c;
    margin-bottom: 24px;
}

.total {
    font-size: 18px;
    margin-bottom: 24px;
}

.card {
    background: #ffffff;
    border-radius: 8px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.12);
    padding: 20px 24px;
    margin-bottom: 24px;
}

.card h2 {
    margin-top: 0;
}

.meta {
    list-style: none;
    padding: 0;
    margin: 0 0 16px 0;
}

.meta li {
    margin-bottom: 4px;
}

table {
    width: 100%;
    border-collapse: collapse;
}

th, td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid #e4e7eb;
}

th {
    background: #f0f2f5;
}

.severity {
    font-weight: bold;
    padding: 2px 8px;
    border-radius: 4px;
    color: #ffffff;
}

.severity-LOW {
    background: #3e7c17;
}

.severity-MEDIUM {
    background: #c27c0e;
}

.severity-HIGH {
    background: #d64545;
}

.severity-CRITICAL {
    background: #7b1e1e;
}
"""


def build_alert_rows(alerts):

    rows = []

    for alert in alerts:

        severity = escape(alert["severity"])

        rows.append(
            "<tr>"
            f"<td><span class=\"severity severity-{severity}\">"
            f"{severity}</span></td>"
            f"<td>{escape(alert['type'])}</td>"
            f"<td>{escape(alert['mitre'])}</td>"
            f"<td>{escape(get_alert_details(alert))}</td>"
            "</tr>"
        )

    return "\n".join(rows)


def build_incident_card(number, incident):

    alerts = incident["alerts"]

    techniques = sorted({
        alert["mitre"]
        for alert in alerts
    })

    return f"""
<div class="card">
    <h2>Incident {number}</h2>
    <ul class="meta">
        <li><strong>Host:</strong> {escape(incident['host'])}</li>
        <li><strong>User:</strong> {escape(incident['user'])}</li>
        <li><strong>Alert Count:</strong> {len(alerts)}</li>
        <li><strong>MITRE Techniques:</strong> {escape(', '.join(techniques))}</li>
    </ul>
    <table>
        <tr>
            <th>Severity</th>
            <th>Alert Type</th>
            <th>MITRE</th>
            <th>Details</th>
        </tr>
        {build_alert_rows(alerts)}
    </table>
</div>
"""


def build_html_report(incidents):

    generated = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M UTC")

    cards = "\n".join(
        build_incident_card(number, incident)
        for number, incident in enumerate(
            incidents,
            start=1
        )
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Incident Report</title>
<style>
{CSS}
</style>
</head>
<body>
<h1>Incident Report</h1>
<p class="generated">Generated: {generated}</p>
<p class="total"><strong>Total Incidents:</strong> {len(incidents)}</p>
{cards}
</body>
</html>
"""


def export_html_report(
    incidents,
    output_path="reports/incident_report.html"
):

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:
        file.write(
            build_html_report(incidents)
        )

    return output_path
