from parser.statistics import (
    get_event_id_counts,
    get_top_users,
    get_top_hosts
)

from timeline.timeline_filter import (
    filter_by_user,
    filter_by_host
)

from reports.markdown_report import (
    export_markdown_report
)

from reports.html_report import (
    export_html_report
)

from reports.csv_export import (
    export_timeline_to_csv
)

from pipeline import run_analysis


def main():

    results = run_analysis()

    normalised_events = results["events"]
    timeline = results["timeline"]
    alerts = results["alerts"]
    incidents = results["incidents"]
    correlated_incidents = results["correlated_incidents"]
    summary = results["summary"]
    iocs = results["iocs"]

    export_timeline_to_csv(
        timeline
    )

    user_timeline = filter_by_user(
        timeline,
        "backup_admin"
    )

    host_timeline = filter_by_host(
        timeline,
        "WORKSTATION01"
    )

    report_path = export_markdown_report(
        incidents,
        summary=summary,
        iocs=iocs
    )

    html_report_path = export_html_report(
        incidents,
        summary=summary,
        iocs=iocs
    )

    print(f"Loaded {len(normalised_events)} events\n")

    print("Executive Summary")
    print("-" * 20)
    print(summary["overview"])
    print()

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

    print("\nTop Users")
    print("-" * 20)

    for user, count in get_top_users(
        normalised_events
    ).items():
        print(f"{user}: {count}")

    print("\nTop Hosts")
    print("-" * 20)

    for host, count in get_top_hosts(
        normalised_events
    ).items():
        print(f"{host}: {count}")

    print("\nAlerts")
    print("-" * 20)

    for alert in alerts:

        output = (
            f"[{alert['severity']}] "
            f"{alert['type']} | "
            f"User: {alert['user']} | "
            f"MITRE: {alert['mitre']}"
        )

        if "service" in alert:
            output += (
                f" | Service: {alert['service']}"
            )

        if "task" in alert:
            output += (
                f" | Task: {alert['task']}"
            )

        print(output)

    print("\nIncidents")
    print("-" * 20)

    for incident in incidents:

        print(
            f"\nHost: "
            f"{incident['host']}"
        )

        print(
            f"User: "
            f"{incident['user']}"
        )

        print(
            f"Alert Count: "
            f"{len(incident['alerts'])}"
        )

        for alert in incident["alerts"]:
            print(
                f" - {alert['type']}"
            )

    print("\nCorrelated Incidents")
    print("-" * 20)

    for number, incident in enumerate(
        correlated_incidents,
        start=1
    ):

        print(
            f"\nIncident {number} "
            f"[{incident['severity']}]"
        )

        print(
            f"Users: "
            f"{', '.join(incident['users'])}"
        )

        print(
            f"Hosts: "
            f"{', '.join(incident['hosts'])}"
        )

        print(
            f"Alert Count: "
            f"{len(incident['alerts'])}"
        )

        for alert in incident["alerts"]:
            print(
                f" - {alert['type']} "
                f"({alert.get('user', 'Unknown')}"
                f" on {alert.get('host', 'Unknown')})"
            )

    print("\nTimeline")
    print("-" * 20)

    for event in timeline:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']} | "
            f"{event['user']}"
        )

    print("\nTimeline For User: backup_admin")
    print("-" * 30)

    for event in user_timeline:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']}"
        )

    print("\nTimeline For Host: WORKSTATION01")
    print("-" * 30)

    for event in host_timeline:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']} | "
            f"{event['user']}"
        )

    print(
        "\nTimeline exported to timeline.csv"
    )

    print(
        f"Incident report exported to {report_path}"
    )

    print(
        f"HTML report exported to {html_report_path}"
    )


if __name__ == "__main__":
    main()
