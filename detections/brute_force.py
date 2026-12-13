from collections import Counter
from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_brute_force(events, threshold=3):
    failed_logins = [
        event
        for event in events
        if event["event_id"] == 4625
    ]

    user_counts = Counter(
        event["user"]
        for event in failed_logins
    )

    user_hosts = {}

    for event in failed_logins:
        user_hosts[event["user"]] = event["host"]

    alerts = []

    for user, count in user_counts.items():
        if count >= threshold:
            alerts.append({
                "type": "Brute Force Login",
                "user": user,
                "host": user_hosts[user],
                "count": count,
                "mitre": MITRE_MAPPINGS[
                    "Brute Force Login"
                ],
                "severity": SEVERITY_LEVELS[
                    "Brute Force Login"
                ]
            })

    return alerts