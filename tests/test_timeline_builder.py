from timeline.timeline_builder import (
    build_timeline
)


def test_build_timeline():

    events = [
        {
            "timestamp": "2026-11-01T09:30:00"
        },
        {
            "timestamp": "2026-11-01T09:15:00"
        }
    ]

    timeline = build_timeline(events)

    assert (
        timeline[0]["timestamp"]
        == "2026-11-01T09:15:00"
    )