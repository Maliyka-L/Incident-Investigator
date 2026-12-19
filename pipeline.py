import os

from parser.json_loader import load_json_events
from parser.normaliser import normalise_event
from parser.anonymiser import anonymise_events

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

from timeline.incident_grouping import (
    group_incidents,
    correlate_incidents
)

from reports.executive_summary import (
    build_executive_summary
)

from reports.ioc_extraction import (
    extract_iocs
)


DEFAULT_EVENTS_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "data",
    "samples",
    "sample_events.json"
)

DETECTIONS = [
    detect_brute_force,
    detect_login_after_bruteforce,
    detect_new_user_account,
    detect_admin_group_addition,
    detect_suspicious_powershell,
    detect_office_shell_spawn,
    detect_service_installation,
    detect_scheduled_task_creation,
    detect_security_log_cleared,
    detect_credential_dumping
]


def run_detections(events):

    alerts = []

    for detection in DETECTIONS:
        alerts.extend(
            detection(events)
        )

    return alerts


def analyse_events(normalised_events):

    timeline = build_timeline(
        normalised_events
    )

    alerts = run_detections(
        normalised_events
    )

    incidents = group_incidents(
        alerts
    )

    return {
        "events": normalised_events,
        "timeline": timeline,
        "alerts": alerts,
        "incidents": incidents,
        "correlated_incidents": correlate_incidents(
            incidents
        ),
        "summary": build_executive_summary(
            incidents,
            alerts
        ),
        "iocs": extract_iocs(
            alerts,
            normalised_events
        )
    }


def run_analysis(
    events_path=DEFAULT_EVENTS_PATH,
    anonymise=False
):

    events = load_json_events(
        events_path
    )

    normalised_events = [
        normalise_event(event)
        for event in events
    ]

    anonymiser = None

    if anonymise:
        normalised_events, anonymiser = anonymise_events(
            normalised_events
        )

    results = analyse_events(
        normalised_events
    )

    results["anonymiser"] = anonymiser

    return results
