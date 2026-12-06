from detections.service_installation import (
    detect_service_installation
)


def test_service_installation():

    events = [
        {
            "event_id": 7045,
            "user": "backup_admin",
            "service_name": "MaliciousService"
        }
    ]

    alerts = detect_service_installation(
        events
    )

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1543.003"