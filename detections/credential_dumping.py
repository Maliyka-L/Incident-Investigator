from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_credential_dumping(events):
    alerts = []

    for event in events:

        target_process = (
            event.get(
                "target_process",
                ""
            ).lower()
        )

        if target_process == "lsass.exe":

            alerts.append({
                "type": "Credential Dumping Activity",
                "user": event["user"],
                "host": event["host"],
                "mitre": MITRE_MAPPINGS[
                    "Credential Dumping Activity"
                ],
                "severity": SEVERITY_LEVELS[
                    "Credential Dumping Activity"
                ]
            })

    return alerts