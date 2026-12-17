from config import ALERT_SEVERITIES
from timeline.incident_grouping import (
    get_highest_severity
)


def build_incident_cards(incidents):

    cards = []

    for incident in incidents:

        alerts = incident["alerts"]

        cards.append({
            "host": incident["host"],
            "user": incident["user"],
            "alert_count": len(alerts),
            "severity": get_highest_severity(alerts),
            "alert_types": [
                alert["type"]
                for alert in alerts
            ]
        })

    cards.sort(
        key=lambda card: ALERT_SEVERITIES.get(
            card["severity"],
            0
        ),
        reverse=True
    )

    return cards
