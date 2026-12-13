from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_service_installation(events):
    alerts = []

    for event in events:
        if event["event_id"] == 7045:
            alerts.append({
                "type": "New Service Installed",
                "user": event["user"],
                "host": event["host"],
                "service": event["service_name"],
                "mitre": MITRE_MAPPINGS[
                    "New Service Installed"
                ],
                "severity": SEVERITY_LEVELS[
                    "New Service Installed"
                ]
            })

    return alerts