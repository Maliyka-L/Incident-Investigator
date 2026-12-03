from detections.brute_force import detect_brute_force


def test_brute_force_detection():
    events = [
        {"event_id": 4625, "user": "Administrator"},
        {"event_id": 4625, "user": "Administrator"},
        {"event_id": 4625, "user": "Administrator"}
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1110"