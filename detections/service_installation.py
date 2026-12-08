from detections.mitre_mapping import (
    MITRE_MAPPINGS
)

def detect_service_installation(events):
    alerts = []

    for event in events:
        if event["event_id"] == 7045:
            alerts.append({
                "type": "New Service Installed",
                "user": event["user"],
                "service": event["service_name"],
                "mitre": MITRE_MAPPINGS[
                    "New Service Installed"
                ],
                "severity": "HIGH"
            })

    return alerts