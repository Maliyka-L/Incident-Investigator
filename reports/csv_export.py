import csv


def export_timeline_to_csv(
    timeline,
    filename="timeline.csv"
):
    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "Timestamp",
            "Event ID",
            "Event Type",
            "User",
            "Host"
        ])

        for event in timeline:
            writer.writerow([
                event["timestamp"],
                event["event_id"],
                event["event_type"],
                event["user"],
                event["host"]
            ])