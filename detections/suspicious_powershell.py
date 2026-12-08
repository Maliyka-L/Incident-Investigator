from detections.mitre_mapping import (
    MITRE_MAPPINGS
)

def detect_suspicious_powershell(events):
    alerts = []

    for event in events:

        command_line = (
            event.get("command_line", "")
            .lower()
        )

        if (
            "-enc" in command_line
            or "-encodedcommand" in command_line
        ):
            alerts.append({
                "type": "Suspicious PowerShell",
                "user": event["user"],
                "mitre": MITRE_MAPPINGS[
                    "Suspicious PowerShell"
                ],
                "severity": "HIGH"
            })

    return alerts