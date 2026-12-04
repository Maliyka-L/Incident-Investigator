from detections.login_after_bruteforce import (
    detect_login_after_bruteforce
)


def test_login_after_bruteforce():
    events = [
        {"event_id": 4625, "user": "Administrator"},
        {"event_id": 4625, "user": "Administrator"},
        {"event_id": 4625, "user": "Administrator"},
        {"event_id": 4624, "user": "Administrator"}
    ]

    alerts = detect_login_after_bruteforce(events)

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1078"