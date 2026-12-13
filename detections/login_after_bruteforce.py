from detections.mitre_mapping import (
    MITRE_MAPPINGS
)
from detections.severity import (
    SEVERITY_LEVELS
)

def detect_login_after_bruteforce(events, threshold=3):
    alerts = []

    users = {}

    for event in events:
        user = event["user"]

        if user not in users:
            users[user] = []

        users[user].append(event)

    for user, user_events in users.items():
        failed_logins = sum(
            1
            for event in user_events
            if event["event_id"] == 4625
        )

        successful_login = any(
            event["event_id"] == 4624
            for event in user_events
        )

        if failed_logins >= threshold and successful_login:
            login_host = next(
                event["host"]
                for event in user_events
                if event["event_id"] == 4624
            )

            alerts.append({
                "type": "Login After Brute Force",
                "user": user,
                "host": login_host,
                "count": failed_logins,
                "mitre": MITRE_MAPPINGS[
                    "Login After Brute Force"
                ],
                "severity": SEVERITY_LEVELS[
                    "Login After Brute Force"
                ]
            })

    return alerts