from detections.credential_dumping import (
    detect_credential_dumping
)


def test_credential_dumping():

    events = [
        {
            "event_id": 10,
            "user": "backup_admin",
            "target_process": "lsass.exe"
        }
    ]

    alerts = detect_credential_dumping(
        events
    )

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1003.001"