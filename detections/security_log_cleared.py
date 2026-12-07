def detect_security_log_cleared(events):
    alerts = []

    for event in events:
        if event["event_id"] == 1102:
            alerts.append({
                "type": "Security Log Cleared",
                "user": event["user"],
                "mitre": "T1070.001",
                "severity": "CRITICAL"
            })

    return alerts