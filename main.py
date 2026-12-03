from parser.json_loader import load_json_events
from parser.normaliser import normalise_event
from parser.statistics import get_event_id_counts


def main():
    events = load_json_events(
        "data/samples/sample_events.json"
    )

    normalised_events = [
        normalise_event(event)
        for event in events
    ]

    print(f"Loaded {len(normalised_events)} events\n")

    event_counts = get_event_id_counts(
        normalised_events
    )

    print("Event ID Statistics")
    print("-" * 20)

    for event_id, count in event_counts.items():
        print(
            f"Event ID {event_id}: "
            f"{count} occurrence(s)"
        )


if __name__ == "__main__":
    main()