from reports.ioc_extraction import extract_iocs
from reports.markdown_report import build_markdown_report
from reports.html_report import build_html_report


ALERTS = [
    {
        "type": "New Service Installed",
        "user": "backup",
        "host": "PC1",
        "service": "BadService",
        "mitre": "T1543.003",
        "severity": "HIGH"
    }
]

EVENTS = [
    {
        "event_id": 7045,
        "user": "backup",
        "host": "PC1",
        "source_ip": "10.0.0.5",
        "process": "Unknown",
        "parent_process": "Unknown",
        "target_process": "Unknown",
        "service_name": "BadService",
        "task_name": "Unknown"
    },
    {
        "event_id": 4688,
        "user": "backup",
        "host": "PC1",
        "source_ip": "10.0.0.5",
        "process": "cmd.exe",
        "parent_process": "WINWORD.EXE",
        "target_process": "Unknown",
        "service_name": "Unknown",
        "task_name": "Unknown"
    },
    {
        "event_id": 4624,
        "user": "someone_else",
        "host": "PC2",
        "source_ip": "10.0.0.99",
        "process": "Unknown",
        "parent_process": "Unknown",
        "target_process": "Unknown",
        "service_name": "Unknown",
        "task_name": "Unknown"
    }
]


def test_extract_iocs():

    iocs = extract_iocs(ALERTS, EVENTS)

    assert iocs["users"] == ["backup"]
    assert iocs["hosts"] == ["PC1"]
    assert iocs["ip_addresses"] == ["10.0.0.5"]
    assert iocs["processes"] == ["WINWORD.EXE", "cmd.exe"]
    assert iocs["services"] == ["BadService"]
    assert iocs["scheduled_tasks"] == []


def test_iocs_in_reports():

    iocs = extract_iocs(ALERTS, EVENTS)

    incidents = [
        {
            "host": "PC1",
            "user": "backup",
            "alerts": ALERTS
        }
    ]

    markdown = build_markdown_report(
        incidents,
        iocs=iocs
    )

    html = build_html_report(
        incidents,
        iocs=iocs
    )

    assert "## Indicators of Compromise" in markdown
    assert "10.0.0.5" in markdown
    assert "Indicators of Compromise" in html
    assert "10.0.0.99" not in html
