from detections.admin_group_addition import (
    detect_admin_group_addition
)


def test_admin_group_addition():
    events = [
        {
            "event_id": 4732,
            "user": "backup_admin"
        }
    ]

    alerts = detect_admin_group_addition(events)

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1098"