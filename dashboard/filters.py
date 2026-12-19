from config import ALERT_SEVERITIES


def matches(value, selected):

    return not selected or value == selected


def filter_alerts(alerts, user="", host="", severity=""):

    return [
        alert
        for alert in alerts
        if matches(alert.get("user"), user)
        and matches(alert.get("host"), host)
        and matches(alert.get("severity"), severity)
    ]


def filter_events(events, user="", host=""):

    return [
        event
        for event in events
        if matches(event.get("user"), user)
        and matches(event.get("host"), host)
    ]


def get_filter_options(events):

    return {
        "users": sorted({
            event["user"]
            for event in events
        }),
        "hosts": sorted({
            event["host"]
            for event in events
        }),
        "severities": list(ALERT_SEVERITIES)
    }
