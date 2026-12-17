IOC_TYPES = [
    ("users", "Usernames"),
    ("hosts", "Hosts"),
    ("ip_addresses", "IP Addresses"),
    ("processes", "Processes"),
    ("services", "Services"),
    ("scheduled_tasks", "Scheduled Tasks")
]

EMPTY_VALUES = {
    "",
    "Unknown",
    None
}


def add_value(values, value):

    if value not in EMPTY_VALUES:
        values.add(value)


def extract_iocs(alerts, events):

    alert_pairs = {
        (
            alert.get("user", "Unknown"),
            alert.get("host", "Unknown")
        )
        for alert in alerts
    }

    related_events = [
        event
        for event in events
        if (
            event.get("user", "Unknown"),
            event.get("host", "Unknown")
        ) in alert_pairs
    ]

    iocs = {
        key: set()
        for key, label in IOC_TYPES
    }

    for alert in alerts:

        add_value(iocs["users"], alert.get("user"))
        add_value(iocs["hosts"], alert.get("host"))
        add_value(iocs["services"], alert.get("service"))
        add_value(iocs["scheduled_tasks"], alert.get("task"))

    for event in related_events:

        add_value(
            iocs["ip_addresses"],
            event.get("source_ip")
        )

        for field in [
            "process",
            "parent_process",
            "target_process"
        ]:
            add_value(
                iocs["processes"],
                event.get(field)
            )

        if event.get("event_id") == 7045:
            add_value(
                iocs["services"],
                event.get("service_name")
            )

        if event.get("event_id") == 4698:
            add_value(
                iocs["scheduled_tasks"],
                event.get("task_name")
            )

    return {
        key: sorted(values)
        for key, values in iocs.items()
    }
