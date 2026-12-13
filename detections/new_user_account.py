from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_new_user_account(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4720:
            alerts.append({
                "type": "New User Account Created",
                "user": event["user"],
                "host": event["host"],
                "mitre": MITRE_MAPPINGS[
                    "New User Account Created"
                ],
                "severity": SEVERITY_LEVELS[
                    "New User Account Created"
                ]
            })

    return alerts