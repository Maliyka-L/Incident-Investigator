from collections import Counter


def detect_brute_force(events, threshold=3):
    failed_logins = [
        event
        for event in events
        if event["event_id"] == 4625
    ]

    user_counts = Counter(
        event["user"]
        for event in failed_logins
    )

    alerts = []

    for user, count in user_counts.items():
        if count >= threshold:
            alerts.append({
                "type": "Brute Force Login",
                "user": user,
                "count": count,
                "mitre": "T1110",
                "severity": "HIGH"
            })

    return alerts