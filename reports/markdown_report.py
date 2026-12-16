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


def build_summary_lines(summary):

    highest = summary["highest_severity"]

    if summary["highest_severity_alerts"]:
        highest += (
            f" ({', '.join(summary['highest_severity_alerts'])})"
        )

    return [
        "## Executive Summary",
        "",
        summary["overview"],
        "",
        f"- **Total Incidents:** {summary['total_incidents']}",
        f"- **Total Alerts:** {summary['total_alerts']}",
        f"- **Affected Hosts:** {', '.join(summary['affected_hosts']) or 'None'}",
        f"- **Affected Users:** {', '.join(summary['affected_users']) or 'None'}",
        f"- **Highest Severity:** {highest}",
        ""
    ]


def build_markdown_report(incidents, summary=None):

    generated = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Incident Report",
        "",
        f"Generated: {generated}",
        ""
    ]

    if summary:
        lines.extend(
            build_summary_lines(summary)
        )
    else:
        lines.extend([
            f"**Total Incidents:** {len(incidents)}",
            ""
        ])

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
    output_path="reports/incident_report.md",
    summary=None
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
            build_markdown_report(
                incidents,
                summary
            )
        )

    return output_path
