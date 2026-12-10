from reports.csv_export import (
    export_timeline_to_csv
)

import os


def test_csv_export():

    events = [
        {
            "timestamp": "2026-11-01",
            "event_id": 4625,
            "event_type": "Failed Login",
            "user": "Administrator",
            "host": "PC1"
        }
    ]

    export_timeline_to_csv(
        events,
        "test_timeline.csv"
    )

    assert os.path.exists(
        "test_timeline.csv"
    )

    os.remove(
        "test_timeline.csv"
    )