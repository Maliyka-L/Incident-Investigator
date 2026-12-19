from parser.anonymiser import anonymise_events
from pipeline import run_analysis


EVENTS = [
    {"user": "backup_admin", "host": "WORKSTATION01", "source_ip": "192.168.1.10"},
    {"user": "John", "host": "SERVER01", "source_ip": "192.168.1.25"},
    {"user": "backup_admin", "host": "WORKSTATION01", "source_ip": "192.168.1.10"},
    {"user": "Unknown", "host": "WORKSTATION01", "source_ip": "Unknown"}
]


def test_values_are_replaced_consistently():

    anonymised, anonymiser = anonymise_events(EVENTS)

    assert anonymised[0]["user"] == "USER_001"
    assert anonymised[0]["host"] == "HOST_001"
    assert anonymised[0]["source_ip"] == "IP_001"
    assert anonymised[1]["user"] == "USER_002"
    assert anonymised[2] == anonymised[0]


def test_unknown_values_are_kept():

    anonymised, anonymiser = anonymise_events(EVENTS)

    assert anonymised[3]["user"] == "Unknown"
    assert anonymised[3]["source_ip"] == "Unknown"


def test_original_events_are_not_changed():

    anonymise_events(EVENTS)

    assert EVENTS[0]["user"] == "backup_admin"


def test_lookup():

    anonymised, anonymiser = anonymise_events(EVENTS)

    assert anonymiser.lookup("host", "SERVER01") == "HOST_002"


def test_anonymised_analysis_has_no_real_names():

    results = run_analysis(anonymise=True)

    for alert in results["alerts"]:
        assert alert["user"].startswith("USER_")
        assert alert["host"].startswith("HOST_")

    assert all(
        ip.startswith("IP_")
        for ip in results["iocs"]["ip_addresses"]
    )
