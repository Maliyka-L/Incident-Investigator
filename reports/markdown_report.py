import os
from datetime import datetime, timezone


def get_alert_details(alert):

    details = []

    if "count" in alert:
        details.append(
            f"Attempts: {alert['count']}"
        )

    if "service" in alert:
        details.append(
            f"Service: {alert['service']}"
        )

    if "task" in alert:
        details.append(
            f"Task: {alert['task']}"
        )

    if not details:
        return "-"

    return ", ".join(details)


def build_markdown_report(incidents):

    generated = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Incident Report",
        "",
        f"Generated: {generated}",
        "",
        f"**Total Incidents:** {len(incidents)}",
        ""
    ]

    for number, incident in enumerate(
        incidents,
        start=1
    ):

        alerts = incident["alerts"]

        techniques = sorted({
            alert["mitre"]
            for alert in alerts
        })

        lines.extend([
            f"## Incident {number}",
            "",
            f"- **Host:** {incident['host']}",
            f"- **User:** {incident['user']}",
            f"- **Alert Count:** {len(alerts)}",
            f"- **MITRE Techniques:** {', '.join(techniques)}",
            "",
            "| Severity | Alert Type | MITRE | Details |",
            "| --- | --- | --- | --- |"
        ])

        for alert in alerts:
            lines.append(
                f"| {alert['severity']} "
                f"| {alert['type']} "
                f"| {alert['mitre']} "
                f"| {get_alert_details(alert)} |"
            )

        lines.append("")

    return "\n".join(lines)


def export_markdown_report(
    incidents,
    output_path="reports/incident_report.md"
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
            build_markdown_report(incidents)
        )

    return output_path
