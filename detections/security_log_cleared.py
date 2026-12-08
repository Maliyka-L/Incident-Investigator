from detections.mitre_mapping import (
    MITRE_MAPPINGS
)

def detect_security_log_cleared(events):
    alerts = []

    for event in events:
        if event["event_id"] == 1102:
            alerts.append({
                "type": "Security Log Cleared",
                "user": event["user"],
                "mitre": MITRE_MAPPINGS[
                    "Security Log Cleared"
                ],
                "severity": "CRITICAL"
            })

    return alerts