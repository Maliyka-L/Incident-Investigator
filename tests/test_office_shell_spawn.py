from detections.office_shell_spawn import (
    detect_office_shell_spawn
)


def test_office_shell_spawn():

    events = [
        {
            "user": "backup_admin",
            "parent_process": "WINWORD.EXE",
            "process": "cmd.exe"
        }
    ]

    alerts = detect_office_shell_spawn(
        events
    )

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1204"