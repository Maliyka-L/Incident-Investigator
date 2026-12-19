from dashboard.filters import (
    filter_alerts,
    filter_events,
    get_filter_options
)


ALERTS = [
    {"type": "A", "user": "admin", "host": "PC1", "severity": "HIGH"},
    {"type": "B", "user": "backup", "host": "PC1", "severity": "CRITICAL"},
    {"type": "C", "user": "admin", "host": "PC2", "severity": "MEDIUM"}
]

EVENTS = [
    {"user": "admin", "host": "PC1"},
    {"user": "backup", "host": "PC1"},
    {"user": "admin", "host": "PC2"}
]


def test_no_filters_returns_everything():

    assert filter_alerts(ALERTS) == ALERTS


def test_filter_by_user():

    result = filter_alerts(ALERTS, user="admin")

    assert [alert["type"] for alert in result] == ["A", "C"]


def test_filter_by_host_and_severity():

    result = filter_alerts(
        ALERTS,
        host="PC1",
        severity="CRITICAL"
    )

    assert [alert["type"] for alert in result] == ["B"]


def test_filter_events():

    result = filter_events(EVENTS, host="PC2")

    assert result == [{"user": "admin", "host": "PC2"}]


def test_filter_options():

    options = get_filter_options(EVENTS)

    assert options["users"] == ["admin", "backup"]
    assert options["hosts"] == ["PC1", "PC2"]
    assert "CRITICAL" in options["severities"]
