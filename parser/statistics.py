from collections import Counter


def get_event_id_counts(events):
    """
    Count occurrences of each Event ID.
    """

    return Counter(
        event["event_id"]
        for event in events
    )

def get_top_users(events):
    return Counter(
        event["user"]
        for event in events
    )


def get_top_hosts(events):
    return Counter(
        event["host"]
        for event in events
    )