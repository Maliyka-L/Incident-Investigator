from parser.json_loader import load_json_events


def main():
    events = load_json_events(
        "data/samples/sample_events.json"
    )

    print(f"Loaded {len(events)} events\n")

    for event in events:
        print(
            f"Time: {event['timestamp']} | "
            f"Event ID: {event['event_id']} | "
            f"User: {event['user']} | "
            f"Host: {event['host']}"
        )


if __name__ == "__main__":
    main()