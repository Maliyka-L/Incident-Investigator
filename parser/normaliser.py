def normalise_event(event):
    """
    Convert an event into a standard format.
    """

    return {
    "timestamp": event.get("timestamp"),
    "event_id": event.get("event_id"),
    "user": event.get("user", "Unknown"),
    "host": event.get("host", "Unknown"),
    "source_ip": event.get("source_ip", "Unknown"),
    "event_type": event.get("event_type", "Unknown"),
    "process": event.get("process", "Unknown"),
    "parent_process": event.get("parent_process", "Unknown"),
    "command_line": event.get("command_line", ""),
    "service_name": event.get("service_name", "Unknown"),
    "task_name": event.get("task_name", "Unknown"),
    "task_name": event.get("task_name", "Unknown"),
    "target_process": event.get("target_process", "Unknown")
}