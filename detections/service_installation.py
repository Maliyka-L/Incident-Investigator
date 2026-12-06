def detect_service_installation(events):
    alerts = []

    for event in events:
        if event["event_id"] == 7045:
            alerts.append({
                "type": "New Service Installed",
                "user": event["user"],
                "service": event["service_name"],
                "mitre": "T1543.003",
                "severity": "HIGH"
            })

    return alerts