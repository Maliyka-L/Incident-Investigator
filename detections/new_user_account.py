from detections.mitre_mapping import (
    MITRE_MAPPINGS
)

def detect_new_user_account(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4720:
            alerts.append({
                "type": "New User Account Created",
                "user": event["user"],
                "mitre": MITRE_MAPPINGS[
                    "New User Account Created"
                ],
                "severity": "MEDIUM"
            })

    return alerts