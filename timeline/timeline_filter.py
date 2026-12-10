def filter_by_user(events, user):
    return [
        event
        for event in events
        if event["user"] == user
    ]


def filter_by_host(events, host):
    return [
        event
        for event in events
        if event["host"] == host
    ]