from detections.suspicious_powershell import (
    detect_suspicious_powershell
)


def test_suspicious_powershell():
    events = [
        {
            "user": "Administrator",
            "command_line":
            "powershell.exe -enc SQBFAFgA"
        }
    ]

    alerts = detect_suspicious_powershell(
        events
    )

    assert len(alerts) == 1
    assert alerts[0]["mitre"] == "T1059.001"