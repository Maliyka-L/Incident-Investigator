from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_scheduled_task_creation(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4698:
            alerts.append({
                "type": "Scheduled Task Created",
                "user": event["user"],
                "host": event["host"],
                "task": event["task_name"],
                "mitre": MITRE_MAPPINGS[
                    "Scheduled Task Created"
                ],
                "severity": SEVERITY_LEVELS[
                    "Scheduled Task Created"
                ]
            })

    return alerts