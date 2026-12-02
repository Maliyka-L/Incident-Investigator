from parser.json_loader import load_json_events
from parser.normaliser import normalise_event


def main():
    events = load_json_events(
        "data/samples/sample_events.json"
    )

    print(f"Loaded {len(events)} events\n")

    normalised_events = []

    for event in events:
        normalised_events.append(
            normalise_event(event)
        )

    for event in normalised_events:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']} | "
            f"{event['user']} | "
            f"{event['host']}"
        )


if __name__ == "__main__":
    main()