from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_office_shell_spawn(events):
    alerts = []

    office_apps = [
        "WINWORD.EXE",
        "EXCEL.EXE",
        "POWERPNT.EXE"
    ]

    shells = [
        "cmd.exe",
        "powershell.exe"
    ]

    for event in events:

        parent = event.get(
            "parent_process",
            ""
        )

        process = event.get(
            "process",
            ""
        ).lower()

        if (
            parent in office_apps
            and process in shells
        ):
            alerts.append({
                "type": "Office Application Spawned Shell",
                "user": event["user"],
                "host": event["host"],
                "mitre": MITRE_MAPPINGS[
                    "Office Application Spawned Shell"
                ],
                "severity": SEVERITY_LEVELS[
                    "Office Application Spawned Shell"
                ]
            })

    return alerts