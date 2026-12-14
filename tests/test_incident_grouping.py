from timeline.incident_grouping import (
    group_incidents
)


def test_group_incidents():

    alerts = [
        {
            "host": "PC1",
            "user": "admin",
            "type": "Alert 1"
        },
        {
            "host": "PC1",
            "user": "admin",
            "type": "Alert 2"
        },
        {
            "host": "PC1",
            "user": "guest",
            "type": "Alert 3"
        }
    ]

    incidents = group_incidents(
        alerts
    )

    assert len(incidents) == 2