def detect_scheduled_task_creation(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4698:
            alerts.append({
                "type": "Scheduled Task Created",
                "user": event["user"],
                "task": event["task_name"],
                "mitre": "T1053.005",
                "severity": "HIGH"
            })

    return alerts