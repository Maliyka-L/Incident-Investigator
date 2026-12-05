def detect_admin_group_addition(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4732:
            alerts.append({
                "type": "User Added To Administrators Group",
                "user": event["user"],
                "mitre": "T1098",
                "severity": "HIGH"
            })

    return alerts