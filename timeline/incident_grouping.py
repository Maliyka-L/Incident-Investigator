from config import ALERT_SEVERITIES


def group_incidents(alerts):

    incidents = {}

    for alert in alerts:

        host = alert.get(
            "host",
            "Unknown"
        )

        user = alert.get(
            "user",
            "Unknown"
        )

        incident_key = (
            f"{host}:{user}"
        )

        if incident_key not in incidents:

            incidents[incident_key] = {
                "host": host,
                "user": user,
                "alerts": []
            }

        incidents[incident_key][
            "alerts"
        ].append(alert)

    return list(
        incidents.values()
    )


def get_highest_severity(alerts):

    highest = "LOW"

    for alert in alerts:

        severity = alert.get(
            "severity",
            "LOW"
        )

        if (
            ALERT_SEVERITIES.get(severity, 0)
            > ALERT_SEVERITIES[highest]
        ):
            highest = severity

    return highest


def is_linked(incident, group):

    user = incident["user"]
    host = incident["host"]

    shares_user = (
        user != "Unknown"
        and user in group["users"]
    )

    shares_host = (
        host != "Unknown"
        and host in group["hosts"]
    )

    return shares_user or shares_host


def correlate_incidents(incidents):

    groups = []

    for incident in incidents:

        matches = [
            group
            for group in groups
            if is_linked(incident, group)
        ]

        merged = {
            "users": set(),
            "hosts": set(),
            "alerts": []
        }

        for group in matches:

            merged["users"].update(
                group["users"]
            )

            merged["hosts"].update(
                group["hosts"]
            )

            merged["alerts"].extend(
                group["alerts"]
            )

            groups.remove(group)

        merged["users"].add(
            incident["user"]
        )

        merged["hosts"].add(
            incident["host"]
        )

        merged["alerts"].extend(
            incident["alerts"]
        )

        groups.append(merged)

    correlated = []

    for group in groups:

        correlated.append({
            "users": sorted(group["users"]),
            "hosts": sorted(group["hosts"]),
            "alerts": group["alerts"],
            "severity": get_highest_severity(
                group["alerts"]
            )
        })

    correlated.sort(
        key=lambda incident: ALERT_SEVERITIES[
            incident["severity"]
        ],
        reverse=True
    )

    return correlated
