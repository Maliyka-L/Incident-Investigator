from collections import Counter


def get_event_id_counts(events):
    """
    Count occurrences of each Event ID.
    """

    return Counter(
        event["event_id"]
        for event in events
    )