from parser.json_loader import load_json_events
from parser.normaliser import normalise_event

from parser.statistics import (
    get_event_id_counts,
    get_top_users,
    get_top_hosts
)

from detections.brute_force import detect_brute_force
from detections.login_after_bruteforce import detect_login_after_bruteforce
from detections.new_user_account import detect_new_user_account
from detections.admin_group_addition import (
    detect_admin_group_addition
)
from detections.suspicious_powershell import (
    detect_suspicious_powershell
)
from detections.office_shell_spawn import (
    detect_office_shell_spawn
)
from detections.service_installation import (
    detect_service_installation
)
from detections.scheduled_task_creation import (
    detect_scheduled_task_creation
)
from detections.security_log_cleared import (
    detect_security_log_cleared
)
from detections.credential_dumping import (
    detect_credential_dumping
)

from timeline.timeline_builder import (
    build_timeline
)

from timeline.timeline_filter import (
    filter_by_user,
    filter_by_host
)

from timeline.incident_grouping import (
    group_incidents,
    correlate_incidents
)

from reports.markdown_report import (
    export_markdown_report
)

from reports.html_report import (
    export_html_report
)

from reports.executive_summary import (
    build_executive_summary
)

from reports.ioc_extraction import (
    extract_iocs
)

from reports.csv_export import (
    export_timeline_to_csv
)


def main():

    events = load_json_events(
        "data/samples/sample_events.json"
    )

    normalised_events = [
        normalise_event(event)
        for event in events
    ]

    timeline = build_timeline(
        normalised_events
    )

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

    alerts = detect_brute_force(
        normalised_events
    )

    alerts.extend(
        detect_login_after_bruteforce(
            normalised_events
        )
    )

    alerts.extend(
        detect_new_user_account(
            normalised_events
        )
    )

    alerts.extend(
        detect_admin_group_addition(
            normalised_events
        )
    )

    alerts.extend(
        detect_suspicious_powershell(
            normalised_events
        )
    )

    alerts.extend(
        detect_office_shell_spawn(
            normalised_events
        )
    )

    alerts.extend(
        detect_service_installation(
            normalised_events
        )
    )

    alerts.extend(
        detect_scheduled_task_creation(
            normalised_events
        )
    )

    alerts.extend(
        detect_security_log_cleared(
            normalised_events
        )
    )

    alerts.extend(
        detect_credential_dumping(
            normalised_events
        )
    )

    incidents = group_incidents(
        alerts
    )

    summary = build_executive_summary(
        incidents,
        alerts
    )

    iocs = extract_iocs(
        alerts,
        normalised_events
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

    correlated_incidents = correlate_incidents(
        incidents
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
