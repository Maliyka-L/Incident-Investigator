from detections.security_log_cleared import (
    detect_security_log_cleared
)


def test_security_log_cleared():

    events = [
        {
            "event_id": 1102,
            "user": "backup_admin"
        }
    ]

    alerts = detect_security_log_cleared(events)

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1070.001"
