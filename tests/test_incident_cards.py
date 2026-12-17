from dashboard.incident_cards import build_incident_cards


def test_incident_cards_sorted_by_severity():

    incidents = [
        {
            "host": "PC1",
            "user": "admin",
            "alerts": [
                {"type": "New User Account Created", "severity": "MEDIUM"}
            ]
        },
        {
            "host": "PC1",
            "user": "backup",
            "alerts": [
                {"type": "Brute Force Login", "severity": "HIGH"},
                {"type": "Security Log Cleared", "severity": "CRITICAL"}
            ]
        }
    ]

    cards = build_incident_cards(incidents)

    assert cards[0]["user"] == "backup"
    assert cards[0]["severity"] == "CRITICAL"
    assert cards[0]["alert_count"] == 2
    assert cards[1]["severity"] == "MEDIUM"
