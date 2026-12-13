from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_security_log_cleared(events):
    alerts = []

    for event in events:
        if event["event_id"] == 1102:
            alerts.append({
                "type": "Security Log Cleared",
                "user": event["user"],
                "host": event["host"],
                "mitre": MITRE_MAPPINGS[
                    "Security Log Cleared"
                ],
                "severity": SEVERITY_LEVELS[
                    "Security Log Cleared"
                ]
            })

    return alerts