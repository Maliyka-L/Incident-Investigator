import argparse

from config import ANONYMISE_DATA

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

from reports.siem_export import (
    export_siem_alerts
)

from pipeline import run_analysis


FOCUS_USER = "backup_admin"
FOCUS_HOST = "WORKSTATION01"


def parse_arguments():

    arg_parser = argparse.ArgumentParser(
        description="Incident Investigator"
    )

    arg_parser.add_argument(
        "--anonymise",
        action="store_true",
        help="Replace usernames, hostnames and IP addresses before analysis"
    )

    return arg_parser.parse_args()


def main():

    args = parse_arguments()

    anonymise = args.anonymise or ANONYMISE_DATA

    results = run_analysis(
        anonymise=anonymise
    )

    anonymiser = results["anonymiser"]

    focus_user = FOCUS_USER
    focus_host = FOCUS_HOST
    suffix = ""

    if anonymiser:
        focus_user = anonymiser.lookup("user", FOCUS_USER)
        focus_host = anonymiser.lookup("host", FOCUS_HOST)
        suffix = "_anonymised"

    normalised_events = results["events"]
    timeline = results["timeline"]
    alerts = results["alerts"]
    incidents = results["incidents"]
    correlated_incidents = results["correlated_incidents"]
    summary = results["summary"]
    iocs = results["iocs"]

    csv_path = f"timeline{suffix}.csv"

    export_timeline_to_csv(
        timeline,
        csv_path
    )

    user_timeline = filter_by_user(
        timeline,
        focus_user
    )

    host_timeline = filter_by_host(
        timeline,
        focus_host
    )

    report_path = export_markdown_report(
        incidents,
        f"reports/incident_report{suffix}.md",
        summary=summary,
        iocs=iocs
    )

    html_report_path = export_html_report(
        incidents,
        f"reports/incident_report{suffix}.html",
        summary=summary,
        iocs=iocs
    )

    siem_path = export_siem_alerts(
        alerts,
        f"reports/siem_alerts{suffix}.json"
    )

    print(f"Loaded {len(normalised_events)} events\n")

    if anonymiser:
        print("Anonymisation: ON (usernames, hostnames and IPs replaced)\n")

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

    print(f"\nTimeline For User: {focus_user}")
    print("-" * 30)

    for event in user_timeline:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']}"
        )

    print(f"\nTimeline For Host: {focus_host}")
    print("-" * 30)

    for event in host_timeline:
        print(
            f"{event['timestamp']} | "
            f"{event['event_type']} | "
            f"{event['user']}"
        )

    print(
        f"\nTimeline exported to {csv_path}"
    )

    print(
        f"Incident report exported to {report_path}"
    )

    print(
        f"HTML report exported to {html_report_path}"
    )

    print(
        f"SIEM alerts exported to {siem_path}"
    )


if __name__ == "__main__":
    main()
