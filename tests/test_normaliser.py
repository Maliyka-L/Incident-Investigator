from parser.normaliser import normalise_event


def test_normalise_event():
    event = {
        "timestamp": "2026-11-01T09:15:00",
        "event_id": 4625,
        "user": "Administrator",
        "host": "WORKSTATION01",
        "source_ip": "192.168.1.10",
        "event_type": "Failed Login"
    }

    result = normalise_event(event)

    assert result["event_id"] == 4625
    assert result["user"] == "Administrator"
    assert result["event_type"] == "Failed Login"