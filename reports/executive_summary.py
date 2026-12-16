from timeline.incident_grouping import (
    get_highest_severity
)


def build_executive_summary(incidents, alerts):

    hosts = sorted({
        alert.get("host", "Unknown")
        for alert in alerts
    })

    users = sorted({
        alert.get("user", "Unknown")
        for alert in alerts
    })

    if alerts:

        highest_severity = get_highest_severity(
            alerts
        )

        highest_alerts = sorted({
            alert["type"]
            for alert in alerts
            if alert["severity"] == highest_severity
        })

    else:

        highest_severity = "None"
        highest_alerts = []

    overview = (
        f"{len(incidents)} incident(s) were identified "
        f"from {len(alerts)} alert(s) across "
        f"{len(hosts)} host(s) and {len(users)} user(s)."
    )

    if highest_alerts:
        overview += (
            f" The most serious activity was rated "
            f"{highest_severity}: "
            f"{', '.join(highest_alerts)}."
        )

    return {
        "total_incidents": len(incidents),
        "total_alerts": len(alerts),
        "affected_hosts": hosts,
        "affected_users": users,
        "highest_severity": highest_severity,
        "highest_severity_alerts": highest_alerts,
        "overview": overview
    }
