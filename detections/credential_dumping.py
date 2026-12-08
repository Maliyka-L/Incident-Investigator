from detections.mitre_mapping import (
    MITRE_MAPPINGS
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
                "mitre": MITRE_MAPPINGS[
                    "Credential Dumping Activity"
                ],
                "severity": "CRITICAL"
            })

    return alerts