from timeline.incident_grouping import (
    group_incidents
)


def test_group_incidents():

    alerts = [
        {
            "user": "admin",
            "type": "Alert 1"
        },
        {
            "user": "admin",
            "type": "Alert 2"
        },
        {
            "user": "guest",
            "type": "Alert 3"
        }
    ]

    incidents = group_incidents(
        alerts
    )

    assert len(
        incidents
    ) == 2