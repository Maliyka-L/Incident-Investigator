from detections.scheduled_task_creation import (
    detect_scheduled_task_creation
)


def test_scheduled_task_creation():

    events = [
        {
            "event_id": 4698,
            "user": "backup_admin",
            "task_name": "MaliciousBackupTask"
        }
    ]

    alerts = detect_scheduled_task_creation(
        events
    )

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1053.005"