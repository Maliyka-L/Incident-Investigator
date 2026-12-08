from detections.mitre_mapping import (
    MITRE_MAPPINGS
)

def detect_admin_group_addition(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4732:
            alerts.append({
                "type": "User Added To Administrators Group",
                "user": event["user"],
                "mitre": MITRE_MAPPINGS[
                    "User Added To Administrators Group"
                ],
                "severity": "HIGH"
            })

    return alerts