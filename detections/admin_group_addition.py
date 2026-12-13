from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_admin_group_addition(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4732:
            alerts.append({
                "type": "User Added To Administrators Group",
                "user": event["user"],
                "host": event["host"],
                "mitre": MITRE_MAPPINGS[
                    "User Added To Administrators Group"
                ],
                "severity": SEVERITY_LEVELS[
                    "User Added To Administrators Group"
                ]
            })

    return alerts