from timeline.timeline_filter import (
    filter_by_user,
    filter_by_host
)


def test_filter_by_user():

    events = [
        {"user": "admin"},
        {"user": "guest"}
    ]

    result = filter_by_user(
        events,
        "admin"
    )

    assert len(result) == 1


def test_filter_by_host():

    events = [
        {"host": "PC1"},
        {"host": "PC2"}
    ]

    result = filter_by_host(
        events,
        "PC1"
    )

    assert len(result) == 1