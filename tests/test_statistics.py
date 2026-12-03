from parser.statistics import get_event_id_counts


def test_event_id_counts():
    events = [
        {"event_id": 4625},
        {"event_id": 4625},
        {"event_id": 4624}
    ]

    counts = get_event_id_counts(events)

    assert counts[4625] == 2
    assert counts[4624] == 1