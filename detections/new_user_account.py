def detect_new_user_account(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4720:
            alerts.append({
                "type": "New User Account Created",
                "user": event["user"],
                "mitre": "T1136",
                "severity": "MEDIUM"
            })

    return alerts